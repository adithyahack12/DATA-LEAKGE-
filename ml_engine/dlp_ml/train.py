"""Train, calibrate, and evaluate Phase 2 content and behavior ML artifacts."""

import json
from pathlib import Path
import time

from dlp_ml.behavior_model import train_and_evaluate_behavior_model
from dlp_ml.content_model import train_and_evaluate_content_model

DEFAULT_ARTIFACTS_DIR = Path(__file__).resolve().parents[1] / "artifacts"


def train_all_models(artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR) -> dict[str, object]:
    """Train TF-IDF+LR content model and calibrated Isolation Forest, saving artifacts."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()
    content_model, content_metrics = train_and_evaluate_content_model()
    content_path = artifacts_dir / "content_classifier.joblib"
    content_model.save(content_path)
    content_train_ms = round((time.perf_counter() - t0) * 1000, 2)

    t1 = time.perf_counter()
    behavior_model, behavior_metrics = train_and_evaluate_behavior_model()
    behavior_path = artifacts_dir / "behavior_isolation_forest.joblib"
    behavior_model.save(behavior_path)
    behavior_train_ms = round((time.perf_counter() - t1) * 1000, 2)

    report = {
        "content_model": {
            "artifact": str(content_path),
            "metrics": content_metrics,
            "train_ms": content_train_ms,
        },
        "behavior_model": {
            "artifact": str(behavior_path),
            "metrics": behavior_metrics,
            "train_ms": behavior_train_ms,
        },
    }
    (artifacts_dir / "training_metrics.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )
    return report


if __name__ == "__main__":
    summary = train_all_models()
    print(json.dumps(summary, indent=2))
