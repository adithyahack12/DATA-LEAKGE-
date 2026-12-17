"""Cached artifact loaders for Phase 2 ML models."""

from functools import lru_cache
from pathlib import Path

from dlp_ml.behavior_model import BehaviorAnomalyModel, train_and_evaluate_behavior_model
from dlp_ml.content_model import ContentClassifier, train_and_evaluate_content_model
from dlp_ml.pii_detector import PiiDetector

DEFAULT_ARTIFACTS_DIR = Path(__file__).resolve().parents[1] / "artifacts"


@lru_cache(maxsize=1)
def get_pii_detector() -> PiiDetector:
    """Return a singleton Presidio PII detector instance."""
    return PiiDetector()


@lru_cache(maxsize=2)
def get_content_classifier(artifacts_dir: Path | None = None) -> ContentClassifier:
    """Load trained TF-IDF + Logistic Regression model, training once if missing."""
    base = artifacts_dir or DEFAULT_ARTIFACTS_DIR
    artifact = base / "content_classifier.joblib"
    if artifact.exists():
        return ContentClassifier.load(artifact)
    model, _ = train_and_evaluate_content_model()
    model.save(artifact)
    return model


@lru_cache(maxsize=2)
def get_behavior_model(artifacts_dir: Path | None = None) -> BehaviorAnomalyModel:
    """Load calibrated Isolation Forest model, training once if missing."""
    base = artifacts_dir or DEFAULT_ARTIFACTS_DIR
    artifact = base / "behavior_isolation_forest.joblib"
    if artifact.exists():
        return BehaviorAnomalyModel.load(artifact)
    model, _ = train_and_evaluate_behavior_model()
    model.save(artifact)
    return model
