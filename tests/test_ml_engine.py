"""Tests for Phase 2 AI/ML components: Presidio Indian PII, TF-IDF+LR, Isolation Forest, Risk Fusion."""

from pathlib import Path

from dlp_ml.behavior_model import BehaviorFeatures, train_and_evaluate_behavior_model
from dlp_ml.content_model import train_and_evaluate_content_model
from dlp_ml.pii_detector import PiiDetector, make_synthetic_aadhaar, verhoeff_validate
from dlp_ml.risk_engine import fuse_risk_score
from dlp_ml.train import train_all_models


def test_aadhaar_verhoeff_validation_and_generation() -> None:
    valid = make_synthetic_aadhaar("23456789012")
    digits = valid.replace(" ", "")
    assert len(digits) == 12
    assert verhoeff_validate(digits) is True

    # Flip last digit -> invalid checksum
    bad_last = str((int(digits[-1]) + 1) % 10)
    assert verhoeff_validate(digits[:-1] + bad_last) is False


def test_presidio_detects_indian_pii_and_masks_findings() -> None:
    detector = PiiDetector()
    aadhaar = make_synthetic_aadhaar("34567890123")
    raw_pan = "ABCPK1234F"
    raw_ifsc = "SBIN0001234"
    text = (
        f"Confidential KYC: Aadhaar {aadhaar}, PAN {raw_pan}, "
        f"IFSC {raw_ifsc}, contact employee@example.com"
    )

    res = detector.analyze(text)
    assert res.entity_counts.get("IN_AADHAAR", 0) == 1
    assert res.entity_counts.get("IN_PAN", 0) == 1
    assert res.entity_counts.get("IN_IFSC", 0) == 1
    assert res.entity_counts.get("EMAIL_ADDRESS", 0) == 1
    assert res.high_risk_entities >= 2
    assert res.pii_score >= 70.0

    serialized = str(res.findings)
    assert aadhaar.replace(" ", "") not in serialized
    assert raw_pan not in serialized
    assert "employee@example.com" not in serialized


def test_content_classifier_metrics_and_predictions() -> None:
    model, metrics = train_and_evaluate_content_model()
    assert metrics["f1"] >= 0.90

    conf = model.predict("CONFIDENTIAL HR Payroll salary sheet PAN ABCPK1234F bank transfer")
    normal = model.predict("College weekly standup agenda and Python README installation notes")
    assert conf.confidential_prob > 0.70
    assert normal.confidential_prob < 0.35


def test_isolation_forest_uses_frozen_calibration_and_separates_anomalies() -> None:
    model, metrics = train_and_evaluate_behavior_model()
    assert metrics["f1"] >= 0.85

    calib_before = (model.calib_low, model.calib_high)

    normal_pred = model.predict(
        BehaviorFeatures(
            hour_of_day=14,
            is_usb_channel=0,
            file_size_bytes=2048,
            word_count=120,
            pii_entity_count=0,
            content_confidential_prob=0.10,
        )
    )
    anomaly_pred = model.predict(
        BehaviorFeatures(
            hour_of_day=2,
            is_usb_channel=1,
            file_size_bytes=900_000,
            word_count=4500,
            pii_entity_count=8,
            content_confidential_prob=0.95,
        )
    )

    assert (model.calib_low, model.calib_high) == calib_before
    assert anomaly_pred.anomaly_score > normal_pred.anomaly_score
    assert anomaly_pred.is_anomaly is True
    assert normal_pred.is_anomaly is False


def test_risk_fusion_weights_and_usb_pii_floor() -> None:
    low_risk = fuse_risk_score(
        event_type="file_created",
        source_channel="demo_folder",
        file_name="notes.txt",
        drive_letter=None,
        pii_score=0.0,
        pii_entity_counts={},
        pii_findings=[],
        content_confidential_prob=0.08,
        content_top_terms=[],
        behavior_anomaly_score=10.0,
        behavior_is_anomaly=False,
    )
    assert low_risk.should_alert is False
    assert low_risk.severity == "low"

    low_alert = fuse_risk_score(
        event_type="usb_connected",
        source_channel="usb_drive",
        file_name=None,
        drive_letter="E:",
        pii_score=0.0,
        pii_entity_counts={},
        pii_findings=[],
        content_confidential_prob=0.0,
        content_top_terms=[],
        behavior_anomaly_score=20.0,
        behavior_is_anomaly=False,
    )
    assert low_alert.should_alert is True
    assert low_alert.severity == "low"

    medium_alert = fuse_risk_score(
        event_type="file_created",
        source_channel="protected_folder",
        file_name="internal_memo.txt",
        drive_letter=None,
        pii_score=10.0,
        pii_entity_counts={"EMAIL_ADDRESS": 1},
        pii_findings=[],
        content_confidential_prob=0.85,
        content_top_terms=["internal", "confidential"],
        behavior_anomaly_score=65.0,
        behavior_is_anomaly=True,
    )
    assert medium_alert.should_alert is True
    assert medium_alert.severity == "medium"

    high_alert = fuse_risk_score(
        event_type="app_policy_alert",
        source_channel="application",
        file_name="filezilla.exe",
        drive_letter=None,
        pii_score=0.0,
        pii_entity_counts={},
        pii_findings=[],
        content_confidential_prob=0.0,
        content_top_terms=[],
        behavior_anomaly_score=20.0,
        behavior_is_anomaly=False,
    )
    assert high_alert.should_alert is True
    assert high_alert.severity == "high"

    usb_pii = fuse_risk_score(
        event_type="usb_file_created",
        source_channel="usb_drive",
        file_name="kyc.csv",
        drive_letter="E:",
        pii_score=80.0,
        pii_entity_counts={"IN_AADHAAR": 1},
        pii_findings=[{"entity_type": "IN_AADHAAR", "masked_value": "XXXX-XXXX-0123"}],
        content_confidential_prob=0.85,
        content_top_terms=["aadhaar", "kyc"],
        behavior_anomaly_score=80.0,
        behavior_is_anomaly=True,
    )
    assert usb_pii.should_alert is True
    assert usb_pii.risk_score >= 85
    assert usb_pii.severity == "critical"


def test_train_all_models_writes_artifacts(tmp_path: Path) -> None:
    report = train_all_models(artifacts_dir=tmp_path)
    assert (tmp_path / "content_classifier.joblib").exists()
    assert (tmp_path / "behavior_isolation_forest.joblib").exists()
    assert (tmp_path / "training_metrics.json").exists()
    assert report["content_model"]["metrics"]["f1"] >= 0.90
    assert report["behavior_model"]["metrics"]["f1"] >= 0.85
