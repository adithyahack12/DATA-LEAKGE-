"""Isolation Forest behavioral anomaly detector with fixed training-time score calibration."""

from dataclasses import dataclass
import math
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES = (
    "hour_of_day",
    "is_off_hours",
    "is_usb_channel",
    "log_file_size",
    "log_word_count",
    "pii_entity_count",
    "content_confidential_prob",
)


@dataclass(frozen=True)
class BehaviorFeatures:
    """Normalized behavioural feature inputs for an endpoint event."""

    hour_of_day: int
    is_usb_channel: int
    file_size_bytes: int
    word_count: int
    pii_entity_count: int
    content_confidential_prob: float

    def to_vector(self) -> list[float]:
        is_off_hours = 1.0 if (self.hour_of_day < 7 or self.hour_of_day >= 20) else 0.0
        return [
            float(self.hour_of_day),
            is_off_hours,
            float(self.is_usb_channel),
            math.log1p(max(0, self.file_size_bytes)),
            math.log1p(max(0, self.word_count)),
            float(max(0, self.pii_entity_count)),
            float(min(1.0, max(0.0, self.content_confidential_prob))),
        ]


@dataclass(frozen=True)
class BehaviorPrediction:
    """Calibrated behavioural anomaly prediction."""

    anomaly_score: float
    is_anomaly: bool
    raw_decision: float


def generate_synthetic_behavior_dataset(seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Generate synthetic normal daytime folder baseline plus labelled off-hours/USB anomalies.

    Returns (X_train_baseline, X_eval_with_labels) where X_eval_with_labels is (X_eval, y_eval).
    """
    rng = np.random.default_rng(seed)
    normal_rows: list[list[float]] = []
    for _ in range(300):
        hour = int(rng.integers(9, 19))
        size = int(rng.integers(256, 45_000))
        words = int(rng.integers(15, 600))
        pii_cnt = int(rng.choice([0, 0, 0, 0, 1], p=[0.75, 0.1, 0.05, 0.05, 0.05]))
        conf_prob = float(rng.uniform(0.02, 0.28))
        normal_rows.append(
            BehaviorFeatures(
                hour_of_day=hour,
                is_usb_channel=0,
                file_size_bytes=size,
                word_count=words,
                pii_entity_count=pii_cnt,
                content_confidential_prob=conf_prob,
            ).to_vector()
        )

    anomaly_rows: list[list[float]] = []
    for _ in range(60):
        hour = int(rng.choice([0, 1, 2, 3, 21, 22, 23]))
        size = int(rng.integers(25_000, 2_500_000))
        words = int(rng.integers(250, 8_000))
        pii_cnt = int(rng.integers(2, 18))
        conf_prob = float(rng.uniform(0.65, 0.99))
        anomaly_rows.append(
            BehaviorFeatures(
                hour_of_day=hour,
                is_usb_channel=1,
                file_size_bytes=size,
                word_count=words,
                pii_entity_count=pii_cnt,
                content_confidential_prob=conf_prob,
            ).to_vector()
        )

    x_train = np.array(normal_rows, dtype=np.float64)
    x_eval = np.vstack([x_train[:60], np.array(anomaly_rows, dtype=np.float64)])
    y_eval = np.array([0] * 60 + [1] * len(anomaly_rows), dtype=np.int64)
    return x_train, (x_eval, y_eval)


class BehaviorAnomalyModel:
    """Isolation Forest wrapper using frozen training-time calibration bounds."""

    def __init__(
        self,
        *,
        scaler: StandardScaler | None = None,
        forest: IsolationForest | None = None,
        calib_low: float = -0.2,
        calib_high: float = 0.2,
    ) -> None:
        self.scaler = scaler or StandardScaler()
        self.forest = forest or IsolationForest(
            n_estimators=150,
            contamination=0.05,
            random_state=42,
        )
        # Fixed calibration bounds established during fit(); never recomputed per inference batch.
        self.calib_low = float(calib_low)
        self.calib_high = float(calib_high)

    def fit(self, x_train: np.ndarray) -> None:
        """Fit scaler + Isolation Forest and freeze calibration bounds from training distribution."""
        x_scaled = self.scaler.fit_transform(x_train)
        self.forest.fit(x_scaled)

        # Higher raw_anomaly means more anomalous (negated sklearn decision_function).
        raw_scores = -self.forest.decision_function(x_scaled)
        low = float(np.percentile(raw_scores, 5))
        high = float(np.percentile(raw_scores, 99))
        if high <= low:
            high = low + 0.1
        # Extend upper bound slightly above the 99th percentile of normal baseline so extreme
        # off-hours USB exfiltration saturates smoothly toward 100 without clipping early.
        span = high - low
        self.calib_low = low
        self.calib_high = high + span * 0.75

    def predict(self, features: BehaviorFeatures) -> BehaviorPrediction:
        """Score a single event using the frozen training calibration bounds."""
        vec = np.array([features.to_vector()], dtype=np.float64)
        x_scaled = self.scaler.transform(vec)
        decision = float(self.forest.decision_function(x_scaled)[0])
        raw_anomaly = -decision
        denom = max(1e-6, self.calib_high - self.calib_low)
        normalized = (raw_anomaly - self.calib_low) / denom
        anomaly_score = round(float(np.clip(normalized, 0.0, 1.0) * 100.0), 2)
        is_anomaly = decision < 0.0 or anomaly_score >= 65.0
        return BehaviorPrediction(
            anomaly_score=anomaly_score,
            is_anomaly=is_anomaly,
            raw_decision=round(decision, 4),
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        bundle: dict[str, Any] = {
            "scaler": self.scaler,
            "forest": self.forest,
            "calib_low": self.calib_low,
            "calib_high": self.calib_high,
            "feature_names": FEATURE_NAMES,
        }
        joblib.dump(bundle, path)

    @classmethod
    def load(cls, path: Path) -> "BehaviorAnomalyModel":
        bundle = joblib.load(path)
        return cls(
            scaler=bundle["scaler"],
            forest=bundle["forest"],
            calib_low=float(bundle["calib_low"]),
            calib_high=float(bundle["calib_high"]),
        )


def train_and_evaluate_behavior_model() -> tuple[BehaviorAnomalyModel, dict[str, float]]:
    """Train Isolation Forest on normal baseline and evaluate separation on held-out anomalies."""
    x_train, (x_eval, y_eval) = generate_synthetic_behavior_dataset()
    model = BehaviorAnomalyModel()
    model.fit(x_train)

    preds = []
    for row in x_eval:
        x_scaled = model.scaler.transform(row.reshape(1, -1))
        decision = float(model.forest.decision_function(x_scaled)[0])
        raw_anomaly = -decision
        denom = max(1e-6, model.calib_high - model.calib_low)
        score = float(np.clip((raw_anomaly - model.calib_low) / denom, 0.0, 1.0) * 100.0)
        preds.append(1 if (decision < 0.0 or score >= 65.0) else 0)

    tp = sum(1 for y, p in zip(y_eval, preds) if y == 1 and p == 1)
    fp = sum(1 for y, p in zip(y_eval, preds) if y == 0 and p == 1)
    fn = sum(1 for y, p in zip(y_eval, preds) if y == 1 and p == 0)
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = (2 * precision * recall) / max(1e-9, precision + recall)
    return model, {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "calib_low": round(model.calib_low, 4),
        "calib_high": round(model.calib_high, 4),
    }
