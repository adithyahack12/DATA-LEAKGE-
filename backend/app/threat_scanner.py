"""Static malware, attack, exploit, and PII threat scanner for uploaded files."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import math
from pathlib import Path
import re
import sys
from typing import Any
import zipfile

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.loader import get_content_classifier, get_pii_detector  # noqa: E402
from dlp_ml.malware_rules import (  # noqa: E402
    EICAR_SIGNATURE,
    THREAT_RULES,
    detect_magic_type,
    inspect_file_threats_static,
    redact_text_preview,
    scan_windows_amsi_buffer,
    shannon_entropy,
)
from dlp_ml.risk_engine import score_to_severity  # noqa: E402

from app.threat_intel import (  # noqa: E402
    detect_brand_typosquatting,
    extract_urls_from_text,
    lookup_malwarebazaar_hash,
    lookup_urlhaus_url_or_host,
    lookup_virustotal_hash,
    should_run_live_network_intel,
)

MAX_SCAN_FILE_BYTES = 10 * 1024 * 1024  # 10 MB cap per upload scan
_redact_text_preview = redact_text_preview


def scan_uploaded_file_bytes(
    *,
    file_name: str,
    data: bytes,
    max_bytes: int = MAX_SCAN_FILE_BYTES,
    check_live_intel: bool = True,
    live_intel_enabled: bool = True,
    virustotal_api_key: str = "",
) -> dict[str, Any]:
    """Perform static signature/attack/URL/PII + optional hash-only threat-intel scan."""
    clean_name = Path(file_name).name or "uploaded_file"
    file_ext = Path(clean_name).suffix.lower()
    size_bytes = len(data)
    if size_bytes == 0:
        raise ValueError("Uploaded file is empty (0 bytes).")
    if size_bytes > max_bytes:
        raise ValueError(f"Uploaded file exceeds maximum allowed scan size ({max_bytes // (1024 * 1024)} MB).")

    static_res = inspect_file_threats_static(clean_name, data)
    sha256 = str(static_res["sha256"])
    magic_type = str(static_res["magic_type"])
    magic_label = str(static_res["magic_label"])
    entropy = float(static_res["entropy"])
    findings: list[dict[str, Any]] = list(static_res["findings"])
    extracted_text = str(static_res["extracted_text"])
    combined_scan_text = str(static_res["combined_scan_text"])
    latin_strings = data[:1048576].decode("utf-8", errors="ignore")
    intel_sources = [
        "Static Malware & Attack Rules",
        "Magic/Entropy & Container Inspector",
        "Presidio Indian PII + TF-IDF ML",
    ]

    amsi_res = scan_windows_amsi_buffer(combined_scan_text or data, clean_name)
    if amsi_res.get("checked"):
        intel_sources.append(str(amsi_res["provider"]))
        if amsi_res.get("verdict") in ("malicious", "blocked_by_admin"):
            findings.append(
                {
                    "rule_id": "windows_amsi_malware_detected",
                    "category": "OS Kernel Antimalware (AMSI)",
                    "severity": "critical",
                    "points": 98,
                    "title": f"Flagged by Windows Kernel AMSI (code {amsi_res.get('result_code')})",
                    "detail": "OS antimalware provider intercepted malicious script/payload inside buffer.",
                }
            )

    # 6. Local AI/ML PII & Content Confidentiality checks (Microsoft Presidio + TF-IDF)
    pii_counts: dict[str, int] = {}
    pii_score = 0.0
    pii_findings: list[dict[str, Any]] = []
    content_prob = 0.0
    content_top_terms: list[str] = []
    text_for_ml = (extracted_text or latin_strings)[:120000]
    if text_for_ml.strip():
        try:
            pii_res = get_pii_detector().analyze(text_for_ml)
            pii_counts = dict(pii_res.entity_counts)
            pii_score = float(pii_res.pii_score)
            pii_findings = list(pii_res.findings)
            if pii_res.total_entities > 0:
                findings.append(
                    {
                        "rule_id": "sensitive_pii_data_exposure",
                        "category": "Data Leakage / Sensitive PII",
                        "severity": "high" if pii_res.high_risk_entities > 0 else "medium",
                        "points": 65 if pii_res.high_risk_entities > 0 else 44,
                        "title": "Sensitive PII detected inside uploaded file",
                        "detail": "Entities: " + ", ".join(f"{k} x{v}" for k, v in sorted(pii_counts.items())),
                    }
                )
        except Exception:
            pass
        try:
            clf_res = get_content_classifier().predict(text_for_ml)
            content_prob = float(clf_res.confidential_prob)
            content_top_terms = list(clf_res.top_terms)
            if content_prob >= 0.72:
                findings.append(
                    {
                        "rule_id": "ml_confidential_document",
                        "category": "ML Confidential Content",
                        "severity": "medium",
                        "points": int(round(content_prob * 55)),
                        "title": f"TF-IDF classifier flagged confidential content ({round(content_prob * 100)}%)",
                        "detail": "Top ML terms: " + (", ".join(content_top_terms[:5]) or "confidential terms"),
                    }
                )
        except Exception:
            pass

    # 7. Extract and check embedded HTTP(S) URLs inside files for phishing/typosquatting/payload links
    embedded_urls = extract_urls_from_text(combined_scan_text, limit=6)
    if embedded_urls:
        intel_sources.append(f"Embedded Document Links ({len(embedded_urls)})")
        from urllib.parse import urlparse

        for emb_url in embedded_urls:
            emb_host = (urlparse(emb_url).hostname or "").lower()
            typo = detect_brand_typosquatting(emb_host)
            lower_u = emb_url.lower()
            if typo is not None:
                findings.append(
                    {
                        "rule_id": "file_embedded_phishing_link",
                        "category": "Embedded Phishing Link",
                        "severity": "critical",
                        "points": 84,
                        "title": f"Embedded phishing/typosquat link ({emb_host})",
                        "detail": typo["reason"],
                    }
                )
            elif any(lower_u.split("?")[0].endswith(ext) for ext in (".exe", ".ps1", ".bat", ".vbs", ".hta", ".scr")) or "@" in (urlparse(emb_url).netloc or ""):
                findings.append(
                    {
                        "rule_id": "file_embedded_malware_download_link",
                        "category": "Embedded Payload Download Link",
                        "severity": "high",
                        "points": 75,
                        "title": f"Suspicious payload download or spoofed URL inside file ({emb_host or 'link'})",
                        "detail": emb_url[:180],
                    }
                )

    # 8. Optional real SHA-256 hash & embedded-URL lookup against abuse.ch MalwareBazaar/URLhaus & VirusTotal
    if should_run_live_network_intel(requested=check_live_intel, configured=live_intel_enabled):
        mb_hit = lookup_malwarebazaar_hash(sha256)
        intel_sources.append("abuse.ch MalwareBazaar (SHA-256)")
        if mb_hit is not None:
            findings.append(
                {
                    "rule_id": "file_malwarebazaar_hash_match",
                    "category": "Real Threat-Intel Malware Match",
                    "severity": "critical",
                    "points": 100,
                    "title": f"Matched known malware hash on {mb_hit['source']}: {mb_hit['malware_family']}",
                    "detail": f"Tags: {', '.join(mb_hit.get('tags') or []) or 'malware'} | SHA-256 verified.",
                }
            )
        vt_hit = lookup_virustotal_hash(sha256, virustotal_api_key)
        if virustotal_api_key.strip():
            intel_sources.append("VirusTotal v3 (SHA-256)")
        if vt_hit is not None:
            findings.append(
                {
                    "rule_id": "file_virustotal_hash_match",
                    "category": "Real Threat-Intel Malware Match",
                    "severity": "critical",
                    "points": 100,
                    "title": f"VirusTotal flagged hash ({vt_hit['malicious_engines']} engines): {vt_hit['threat_label']}",
                    "detail": f"Malicious engines: {vt_hit['malicious_engines']}, Suspicious: {vt_hit['suspicious_engines']}",
                }
            )
        if embedded_urls:
            intel_sources.append("abuse.ch URLhaus (Embedded URLs)")
            for emb_url in embedded_urls[:2]:
                from urllib.parse import urlparse
                emb_host = (urlparse(emb_url).hostname or "").lower()
                uh = lookup_urlhaus_url_or_host(emb_url, emb_host)
                if uh is not None:
                    findings.append(
                        {
                            "rule_id": "file_embedded_urlhaus_hit",
                            "category": "Real Threat-Intel Embedded URL Match",
                            "severity": "critical",
                            "points": 94,
                            "title": f"Embedded link flagged by {uh['source']}",
                            "detail": f"{emb_url[:140]} ({uh['threat']})",
                        }
                    )

    # Aggregate final threat score deterministically without inflating harmless text
    max_rule_pts = max((int(f["points"]) for f in findings), default=0)
    extra_pts = min(20, max(0, len(findings) - 1) * 7) if findings else 0
    threat_score = min(100, max_rule_pts + extra_pts)

    if threat_score >= 70:
        verdict = "malicious"
    elif threat_score >= 35:
        verdict = "suspicious"
    else:
        verdict = "clean"

    severity = score_to_severity(threat_score)
    top_finding = max(findings, key=lambda f: int(f["points"])) if findings else None
    threat_category = top_finding["category"] if top_finding else "Clean File"

    if verdict == "malicious":
        recommendation = "DO NOT OPEN OR EXECUTE. Quarantine/delete the file immediately and isolate the source host."
    elif verdict == "suspicious":
        recommendation = "Review flagged indicators, inspect masked content/macros, and hold transfer pending SOC triage."
    else:
        recommendation = "No known virus signatures, exploit tags, attack strings, or sensitive PII detected."

    return {
        "file_name": clean_name,
        "file_ext": file_ext or "(none)",
        "file_size_bytes": size_bytes,
        "sha256": sha256,
        "magic_type": magic_type,
        "magic_label": magic_label,
        "entropy": entropy,
        "verdict": verdict,
        "severity": severity,
        "threat_score": threat_score,
        "threat_category": threat_category,
        "findings": findings,
        "pii_entity_counts": pii_counts,
        "pii_score": round(pii_score, 2),
        "pii_findings": pii_findings,
        "content_confidential_prob": round(content_prob, 4),
        "content_top_terms": content_top_terms,
        "redacted_excerpt": _redact_text_preview(text_for_ml),
        "intel_sources": intel_sources,
        "embedded_urls": embedded_urls,
        "recommendation": recommendation,
    }
