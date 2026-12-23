"""Weighted 0-100 risk score fusion combining PII, Content ML, and Behavior Anomaly signals."""

from dataclasses import dataclass
from typing import Any, Literal

from dlp_ml.pii_detector import HIGH_RISK_ENTITY_TYPES

AlertSeverity = Literal["low", "medium", "high", "critical"]

WEIGHT_PII = 0.45
WEIGHT_CONTENT = 0.30
WEIGHT_BEHAVIOR = 0.25


@dataclass(frozen=True)
class RiskAssessment:
    """Final fused risk score and explainable evidence."""

    risk_score: int
    severity: AlertSeverity
    should_alert: bool
    title: str
    reason: str
    evidence: dict[str, Any]


def score_to_severity(score: int) -> AlertSeverity:
    """Map integer 0-100 risk score to alert severity tier."""
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 42:
        return "medium"
    return "low"


def fuse_risk_score(
    *,
    event_type: str,
    source_channel: str,
    file_name: str | None,
    drive_letter: str | None,
    pii_score: float,
    pii_entity_counts: dict[str, int],
    pii_findings: list[dict[str, Any]],
    content_confidential_prob: float,
    content_top_terms: list[str],
    behavior_anomaly_score: float,
    behavior_is_anomaly: bool,
    threat_score: float = 0.0,
    malware_detected: bool = False,
    threat_category: str | None = None,
    threat_findings: list[dict[str, Any]] | None = None,
    magic_type: str | None = None,
) -> RiskAssessment:
    """Combine Presidio PII, TF-IDF+LR content probability, Isolation Forest anomaly, and AI malware scores."""
    content_score = min(100.0, max(0.0, content_confidential_prob * 100.0))
    clamped_pii = min(100.0, max(0.0, pii_score))
    clamped_behavior = min(100.0, max(0.0, behavior_anomaly_score))
    clamped_threat = min(100.0, max(0.0, threat_score))
    is_malware = bool(malware_detected or clamped_threat >= 70.0)

    fused = (
        WEIGHT_PII * clamped_pii
        + WEIGHT_CONTENT * content_score
        + WEIGHT_BEHAVIOR * clamped_behavior
    )

    is_usb_write = event_type in ("usb_file_created", "usb_file_modified", "usb_file_moved")
    is_app_policy = event_type == "app_policy_alert"
    is_clipboard_pii = event_type == "clipboard_pii_copy"
    is_clipboard_link = event_type == "clipboard_malicious_link"
    is_network_upload = event_type == "network_upload_detected"
    has_high_risk_pii = any(etype in HIGH_RISK_ENTITY_TYPES for etype in pii_entity_counts)

    policy_floors: list[str] = []
    if is_malware:
        fused = max(fused, max(88.0, clamped_threat))
        policy_floors.append("ai_malware_virus_detected")
    elif clamped_threat >= 35.0:
        fused = max(fused, clamped_threat)
        policy_floors.append("suspicious_threat_indicator")
    elif is_usb_write and has_high_risk_pii:
        fused = max(fused, 85.0)
        policy_floors.append("usb_exfiltration_with_high_risk_pii")
    elif is_clipboard_link:
        fused = max(fused, 82.0)
        policy_floors.append("clipboard_malicious_or_phishing_link")
    elif is_clipboard_pii and has_high_risk_pii:
        fused = max(fused, 75.0)
        policy_floors.append("clipboard_high_risk_pii_copy")
    elif is_usb_write:
        fused = max(fused, 60.0)
        policy_floors.append("removable_usb_file_write")
    elif is_network_upload:
        fused = max(fused, 70.0)
        policy_floors.append("network_egress_transfer_detected")
    elif is_app_policy:
        fused = max(fused, 70.0)
        policy_floors.append("sensitive_transfer_application_detected")
    elif is_clipboard_pii:
        fused = max(fused, 55.0)
        policy_floors.append("clipboard_sensitive_content")
    elif has_high_risk_pii:
        fused = max(fused, 65.0)
        policy_floors.append("high_risk_pii_detected")
    elif event_type == "usb_connected":
        fused = max(fused, 40.0)
        policy_floors.append("usb_device_attached")

    raw_weighted = (
        WEIGHT_PII * clamped_pii
        + WEIGHT_CONTENT * content_score
        + WEIGHT_BEHAVIOR * clamped_behavior
    )
    risk_score = int(round(min(100.0, max(0.0, fused))))
    floor_delta = round(max(0.0, fused - raw_weighted), 2)
    shap_contributions = [
        {
            "feature": "Presidio PII Sensitivity",
            "weight": WEIGHT_PII,
            "raw_score": round(clamped_pii, 2),
            "contribution": round(WEIGHT_PII * clamped_pii, 2),
        },
        {
            "feature": "TF-IDF Confidential Content",
            "weight": WEIGHT_CONTENT,
            "raw_score": round(content_score, 2),
            "contribution": round(WEIGHT_CONTENT * content_score, 2),
        },
        {
            "feature": "IsolationForest Behavioral Anomaly",
            "weight": WEIGHT_BEHAVIOR,
            "raw_score": round(clamped_behavior, 2),
            "contribution": round(WEIGHT_BEHAVIOR * clamped_behavior, 2),
        },
        {
            "feature": "Cyber Threat & Policy Floor Override",
            "weight": 1.0,
            "raw_score": round(clamped_threat, 2),
            "contribution": round(floor_delta, 2),
        },
    ]

    severity = score_to_severity(risk_score)
    should_alert = risk_score >= 35

    detected_labels = ", ".join(sorted(pii_entity_counts.keys())) if pii_entity_counts else "none"
    if is_malware:
        title = f"AI Virus/Malware Detected ({threat_category or 'Malware'}): {file_name or 'file'}"
    elif clamped_threat >= 35.0:
        title = f"Suspicious Threat Payload Detected ({threat_category or 'Suspicious'}): {file_name or 'file'}"
    elif is_usb_write and has_high_risk_pii:
        title = f"Critical PII activity on USB drive ({drive_letter or 'USB'}): {file_name or 'file'}"
    elif is_usb_write:
        title = f"File transfer activity on USB drive ({drive_letter or 'USB'})"
    elif is_clipboard_link:
        title = f"Malicious / phishing link copied to Windows Clipboard: {file_name or 'URL'}"
    elif is_clipboard_pii:
        title = f"Sensitive PII copied to Windows Clipboard ({detected_labels})"
    elif is_network_upload:
        title = f"Outbound network upload / transfer detected: {file_name or 'socket'}"
    elif is_app_policy:
        title = f"Flagged transfer application running: {file_name or 'unknown app'}"
    elif has_high_risk_pii:
        title = f"Sensitive Indian/Financial PII detected in {file_name or 'document'}"
    elif event_type == "usb_connected":
        title = f"Removable USB drive connected ({drive_letter or 'USB'})"
    elif should_alert:
        title = f"Elevated leakage risk detected ({file_name or event_type})"
    else:
        title = "Normal endpoint activity"

    reason = (
        f"Risk score {risk_score}/100 ({severity}): "
        f"PII={round(clamped_pii, 1)} [entities: {detected_labels}], "
        f"Content={round(content_score, 1)}%, "
        f"BehaviorAnomaly={round(clamped_behavior, 1)}"
        + (f", Threat={round(clamped_threat, 1)} [{threat_category or 'none'}]." if clamped_threat > 0 else ".")
    )

    evidence = {
        "phase": 2,
        "weights": {
            "pii": WEIGHT_PII,
            "content": WEIGHT_CONTENT,
            "behavior": WEIGHT_BEHAVIOR,
        },
        "component_scores": {
            "pii_score": round(clamped_pii, 2),
            "content_score": round(content_score, 2),
            "behavior_score": round(clamped_behavior, 2),
            "threat_score": round(clamped_threat, 2),
        },
        "shap_attribution": shap_contributions,
        "pii_entity_counts": pii_entity_counts,
        "pii_findings": pii_findings,
        "content_confidential_prob": round(content_confidential_prob, 4),
        "content_top_terms": content_top_terms,
        "behavior_is_anomaly": behavior_is_anomaly,
        "malware_detected": is_malware,
        "threat_score": round(clamped_threat, 2),
        "threat_category": threat_category,
        "threat_findings": list(threat_findings or []),
        "magic_type": magic_type,
        "policy_floors_applied": policy_floors,
        "source_channel": source_channel,
    }

    return RiskAssessment(
        risk_score=risk_score,
        severity=severity,
        should_alert=should_alert,
        title=title,
        reason=reason,
        evidence=evidence,
    )
