"""Week 14 security hardening tests: JWT tampering, SQLi resistance, CORS, and PII non-leakage."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
import jwt

from dlp_ml.pii_detector import make_synthetic_aadhaar
from conftest import TEST_JWT_SECRET


def test_rejects_tampered_none_alg_and_expired_jwt(api_client: TestClient) -> None:
    import base64
    import json

    # 1a. Unsigned alg=none token
    hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    pld = (
        base64.urlsafe_b64encode(
            json.dumps({"sub": "1", "username": "attacker", "role": "admin"}).encode()
        )
        .decode()
        .rstrip("=")
    )
    none_token = f"{hdr}.{pld}."
    assert (
        api_client.get(
            "/api/v1/alerts",
            headers={"Authorization": f"Bearer {none_token}"},
        ).status_code
        == 401
    )

    # 1b. Wrong-secret HS256 token
    wrong_key_token = jwt.encode(
        {"sub": "1", "username": "attacker", "role": "admin"},
        "wrong-attacker-secret-value-1234567890",
        algorithm="HS256",
    )
    assert (
        api_client.get(
            "/api/v1/alerts",
            headers={"Authorization": f"Bearer {wrong_key_token}"},
        ).status_code
        == 401
    )

    # 2. Expired token signed with real secret
    expired_token = jwt.encode(
        {
            "sub": "1",
            "username": "analyst",
            "role": "analyst",
            "exp": int((datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp()),
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )
    assert (
        api_client.get(
            "/api/v1/alerts",
            headers={"Authorization": f"Bearer {expired_token}"},
        ).status_code
        == 401
    )


def test_sqli_payloads_in_query_filters_are_parameterized(
    api_client: TestClient, auth_headers: dict[str, str]
) -> None:
    resp = api_client.get(
        "/api/v1/events",
        params={"device_id": "x' OR '1'='1", "source_channel": "demo_folder'; DROP TABLE alerts; --"},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    assert resp.json() == []

    # Alerts table remains intact
    alerts_resp = api_client.get("/api/v1/alerts", headers=auth_headers)
    assert alerts_resp.status_code == 200


def test_cors_allows_localhost_flutter_web_and_blocks_unknown_origin(
    api_client: TestClient,
) -> None:
    ok_preflight = api_client.options(
        "/api/v1/auth/login",
        headers={
            "Origin": "http://localhost:54321",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert ok_preflight.status_code == 200
    assert ok_preflight.headers.get("access-control-allow-origin") == "http://localhost:54321"

    bad_preflight = api_client.options(
        "/api/v1/auth/login",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert bad_preflight.headers.get("access-control-allow-origin") is None


def test_raw_indian_pii_never_stored_in_backend_excerpt_or_evidence(
    api_client: TestClient,
    auth_headers: dict[str, str],
    tmp_path: Path,
) -> None:
    from dlp_agent.extractor import extract_document_text_and_summary
    from dlp_ml.loader import get_content_classifier, get_pii_detector

    raw_aadhaar = make_synthetic_aadhaar("45678901234")
    raw_aadhaar_digits = raw_aadhaar.replace(" ", "")
    raw_pan = "ABCPK9876M"
    raw_email = "secret.exec@example.com"

    sample = tmp_path / "sensitive_kyc.txt"
    sample.write_text(
        f"CONFIDENTIAL KYC Aadhaar {raw_aadhaar} PAN {raw_pan} email {raw_email}",
        encoding="utf-8",
    )

    summary, raw_text = extract_document_text_and_summary(sample)
    pii = get_pii_detector().analyze(raw_text)
    content = get_content_classifier().predict(raw_text)

    resp = api_client.post(
        "/api/v1/events",
        json={
            "event_uuid": str(uuid4()),
            "device_id": "WIN11-SEC",
            "username": "sec_test",
            "event_type": "usb_file_created",
            "source_channel": "usb_drive",
            "drive_letter": "E:",
            "file_name": summary.file_name,
            "file_ext": summary.file_ext,
            "file_size_bytes": summary.file_size_bytes,
            "file_sha256": summary.file_sha256,
            "extraction_status": summary.extraction_status,
            "char_count": summary.char_count,
            "word_count": summary.word_count,
            "redacted_excerpt": summary.redacted_excerpt,
            "ml_findings": {
                "pii_entity_counts": pii.entity_counts,
                "pii_score": pii.pii_score,
                "pii_findings": pii.findings,
                "content_confidential_prob": content.confidential_prob,
                "content_top_terms": content.top_terms,
            },
            "occurred_at": datetime(2026, 12, 16, 23, 0, tzinfo=timezone.utc).isoformat(),
        },
        headers=auth_headers,
    )
    assert resp.status_code == 201
    serialized_body = resp.text
    assert raw_aadhaar_digits not in serialized_body
    assert raw_pan not in serialized_body
    assert raw_email not in serialized_body
