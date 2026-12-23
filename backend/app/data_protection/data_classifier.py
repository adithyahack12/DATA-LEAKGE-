"""AI & PII content classifier bridging SentinelDLP Layer 2 intelligence to Layer 1 encryption."""

from dataclasses import dataclass, field
import re
from typing import Any

from app.data_protection.policy_engine import ProtectionPolicy

_AADHAAR_RE = re.compile(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
_CARD_RE = re.compile(r"\b(?:\d{4}[\s-]?){3}\d{4}\b")
_SECRET_RE = re.compile(r"(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|password\s*[:=]\s*\S+)", re.IGNORECASE)

_RESTRICTED_KEYWORDS = (
    "confidential",
    "restricted",
    "payroll",
    "salary",
    "kyc",
    "aadhaar",
    "treasury",
    "acquisition",
    "merger",
    "secret",
    "private key",
    "financial report",
)


@dataclass
class DataClassificationResult:
    """Classification verdict and recommended persistent protection policy."""

    classification: str  # public | internal | confidential | restricted
    should_auto_protect: bool
    confidence: float
    pii_entity_counts: dict[str, int] = field(default_factory=dict)
    matched_signals: list[str] = field(default_factory=list)
    recommended_policy: ProtectionPolicy = field(default_factory=ProtectionPolicy)


def _verhoeff_valid(num_str: str) -> bool:
    digits = re.sub(r"\D", "", num_str)
    if len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    d_table = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ]
    p_table = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ]
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = d_table[c][p_table[idx % 8][int(ch)]]
    return c == 0


def classify_for_protection(
    *,
    file_name: str,
    content_bytes: bytes,
    pii_entity_counts: dict[str, int] | None = None,
    use_ml_models: bool = True,
) -> DataClassificationResult:
    """Classify a document and derive persistent encryption & Zero-Trust defaults."""
    text = content_bytes[:120_000].decode("utf-8", errors="ignore")
    counts: dict[str, int] = dict(pii_entity_counts or {})
    signals: list[str] = []

    if not counts:
        aadhaar_hits = [m.group(0) for m in _AADHAAR_RE.finditer(text)]
        if aadhaar_hits:
            valid_hits = [a for a in aadhaar_hits if _verhoeff_valid(a)]
            counts["IN_AADHAAR"] = len(valid_hits) if valid_hits else len(aadhaar_hits)
        pan_hits = _PAN_RE.findall(text)
        if pan_hits:
            counts["IN_PAN"] = len(pan_hits)
        ifsc_hits = _IFSC_RE.findall(text)
        if ifsc_hits:
            counts["IN_IFSC"] = len(ifsc_hits)
        card_hits = _CARD_RE.findall(text)
        if card_hits:
            counts["CREDIT_CARD"] = len(card_hits)
        secret_hits = _SECRET_RE.findall(text)
        if secret_hits:
            counts["API_SECRET"] = len(secret_hits)

    # Optionally consult trained ML content classifier + Presidio if loaded/available
    ml_prob = 0.0
    if use_ml_models and text.strip():
        try:
            from dlp_ml.loader import get_content_classifier, get_pii_detector  # type: ignore

            pii_res = get_pii_detector().analyze(text[:30_000])
            for k, v in pii_res.entity_counts.items():
                counts[k] = max(int(counts.get(k, 0)), int(v))
            c_res = get_content_classifier().predict(text[:30_000])
            ml_prob = float(getattr(c_res, "confidential_probability", 0.0))
        except Exception:
            pass

    lower_blob = f"{file_name.lower()} {text[:8000].lower()}"
    kw_hits = [kw for kw in _RESTRICTED_KEYWORDS if kw in lower_blob]

    total_pii = sum(int(v) for v in counts.values())
    if total_pii > 0:
        signals.append(f"Detected PII/secrets: {', '.join(f'{k}({v})' for k, v in counts.items() if v > 0)}")
    if kw_hits:
        signals.append(f"Sensitive keywords: {', '.join(kw_hits[:5])}")
    if ml_prob >= 0.7:
        signals.append(f"ML Content Classifier confidence {ml_prob:.2f}")

    if counts.get("IN_AADHAAR", 0) > 0 or counts.get("API_SECRET", 0) > 0 or (total_pii >= 2):
        classification = "restricted"
        should_protect = True
        confidence = max(0.92, ml_prob)
        policy = ProtectionPolicy(
            min_device_trust_score=70,
            allow_copy=False,
            allow_download=False,
            allow_print=False,
            watermark_enabled=True,
            auto_lock_seconds=180,
        )
    elif total_pii > 0 or ml_prob >= 0.65 or len(kw_hits) >= 2:
        classification = "confidential"
        should_protect = True
        confidence = max(0.78, ml_prob)
        policy = ProtectionPolicy(
            min_device_trust_score=60,
            allow_copy=False,
            allow_download=False,
            allow_print=False,
            watermark_enabled=True,
            auto_lock_seconds=300,
        )
    elif kw_hits or ml_prob >= 0.45:
        classification = "internal"
        should_protect = False
        confidence = max(0.55, ml_prob)
        policy = ProtectionPolicy(
            min_device_trust_score=50,
            allow_copy=True,
            allow_download=True,
            allow_print=False,
            watermark_enabled=True,
            auto_lock_seconds=600,
        )
    else:
        classification = "public"
        should_protect = False
        confidence = max(0.35, ml_prob)
        policy = ProtectionPolicy(
            require_registered_device=False,
            min_device_trust_score=0,
            allow_copy=True,
            allow_download=True,
            allow_print=True,
            watermark_enabled=False,
            auto_lock_seconds=900,
        )

    return DataClassificationResult(
        classification=classification,
        should_auto_protect=should_protect,
        confidence=round(confidence, 3),
        pii_entity_counts=counts,
        matched_signals=signals,
        recommended_policy=policy,
    )


def summarize_protection_metadata(res: DataClassificationResult) -> dict[str, Any]:
    """Serialize classification summary into JSON-safe telemetry metadata."""
    return {
        "classification": res.classification,
        "should_auto_protect": res.should_auto_protect,
        "confidence": res.confidence,
        "pii_entity_counts": res.pii_entity_counts,
        "matched_signals": res.matched_signals,
    }
