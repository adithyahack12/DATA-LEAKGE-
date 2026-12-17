"""Thread-safe cached artifact loaders for Phase 2 ML models."""

from functools import lru_cache
from pathlib import Path
import threading

from dlp_ml.behavior_model import BehaviorAnomalyModel, train_and_evaluate_behavior_model
from dlp_ml.content_model import ContentClassifier, train_and_evaluate_content_model
from dlp_ml.pii_detector import PiiDetector

DEFAULT_ARTIFACTS_DIR = Path(__file__).resolve().parents[1] / "artifacts"
_LOAD_LOCK = threading.Lock()


@lru_cache(maxsize=1)
def _cached_pii_detector() -> PiiDetector:
    return PiiDetector()


def get_pii_detector() -> PiiDetector:
    """Return a singleton Presidio PII detector instance safely across threads."""
    with _LOAD_LOCK:
        return _cached_pii_detector()


@lru_cache(maxsize=2)
def _cached_content_classifier(base_str: str) -> ContentClassifier:
    base = Path(base_str)
    artifact = base / "content_classifier.joblib"
    if artifact.exists():
        return ContentClassifier.load(artifact)
    model, _ = train_and_evaluate_content_model()
    model.save(artifact)
    return model


def get_content_classifier(artifacts_dir: Path | None = None) -> ContentClassifier:
    """Load trained TF-IDF + Logistic Regression model, training once if missing."""
    base = artifacts_dir or DEFAULT_ARTIFACTS_DIR
    with _LOAD_LOCK:
        return _cached_content_classifier(str(base))


@lru_cache(maxsize=2)
def _cached_behavior_model(base_str: str) -> BehaviorAnomalyModel:
    base = Path(base_str)
    artifact = base / "behavior_isolation_forest.joblib"
    if artifact.exists():
        return BehaviorAnomalyModel.load(artifact)
    model, _ = train_and_evaluate_behavior_model()
    model.save(artifact)
    return model


def get_behavior_model(artifacts_dir: Path | None = None) -> BehaviorAnomalyModel:
    """Load calibrated Isolation Forest model, training once if missing."""
    base = artifacts_dir or DEFAULT_ARTIFACTS_DIR
    with _LOAD_LOCK:
        return _cached_behavior_model(str(base))
