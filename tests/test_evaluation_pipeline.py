"""Tests for P1 reproducible data pipeline, P6 ablation/PR-AUC/SHAP, and E2E latency."""

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from dlp_ml.data_pipeline import build_feature_dataset
from dlp_ml.evaluate import benchmark_e2e_pipeline, run_ablation_and_benchmark
from dlp_ml.pii_detector import make_synthetic_aadhaar


def test_reproducible_feature_pipeline_and_eda_outputs(tmp_path: Path) -> None:
    summary = build_feature_dataset(output_dir=tmp_path)
    assert (tmp_path / "features_dataset.csv").exists()
    assert (tmp_path / "eda_summary.json").exists()
    assert (tmp_path / "eda_distribution.svg").exists()
    assert summary["total_rows"] >= 100
    assert summary["leakage_positive_count"] > 0
    assert summary["normal_negative_count"] > 0


def test_ablation_pr_auc_and_shap_examples(tmp_path: Path) -> None:
    report = run_ablation_and_benchmark(artifacts_dir=tmp_path)
    assert (tmp_path / "evaluation_report.json").exists()

    ablation = report["ablation_table"]
    fusion_metrics = ablation["full_risk_fusion_engine"]
    keyword_metrics = ablation["keyword_baseline"]

    assert fusion_metrics["pr_auc"] > keyword_metrics["pr_auc"]
    assert fusion_metrics["f1"] >= 0.90
    assert len(report["shap_examples"]) >= 1
    first_shap = report["shap_examples"][0]["explanation"]
    assert "pii_contribution" in first_shap["additive_contributions"]


def test_e2e_latency_under_5_seconds_and_mttr(
    api_client: TestClient,
    auth_headers: dict[str, str],
    tmp_path: Path,
) -> None:
    api_client.post(
        "/api/v1/auth/register",
        json={"username": "bench_analyst", "password": "StrongDemoPassword123"},
    )
    token = api_client.post(
        "/api/v1/auth/login",
        json={"username": "bench_analyst", "password": "StrongDemoPassword123"},
    ).json()["access_token"]
    jwt_headers = {"Authorization": f"Bearer {token}"}

    sample_file = tmp_path / "bench_kyc.txt"
    sample_file.write_text(
        f"CONFIDENTIAL KYC Aadhaar {make_synthetic_aadhaar('23456789012')} PAN ABCPK1234F",
        encoding="utf-8",
    )

    timings = benchmark_e2e_pipeline(
        api_client=api_client,
        auth_headers=auth_headers,
        jwt_headers=jwt_headers,
        sample_file=sample_file,
    )
    assert timings["e2e_detection_to_alert_ms"] < 5000.0
    assert timings["simulated_mttr_ms"] < 2000.0
