"""Shared static malicious URL, brand typosquatting, and phishing extraction rules."""

from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import unquote, urlparse

URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
IPV4_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
URL_ATTACK_PARAM_RE = re.compile(
    r"(<script\b|javascript:|onerror=|onload=|\bunion\s+select\b|\.\./|\bcmd=|powershell\b)",
    re.IGNORECASE,
)

SUSPICIOUS_TLDS = frozenset({".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".top", ".click", ".xyz", ".work"})
DANGEROUS_LINK_EXTS = (".exe", ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".scr", ".dll", ".msi", ".iso", ".apk")
PHISHING_BRAND_HINTS = (
    "paypal",
    "microsoft",
    "office365",
    "google",
    "sbi",
    "hdfc",
    "icici",
    "uidai",
    "aadhaar",
    "verify-login",
    "secure-update",
)

LEGIT_BRAND_DOMAINS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("microsoft", ("microsoft.com", "live.com", "office.com", "outlook.com", "windows.net")),
    ("google", ("google.com", "gmail.com", "googleapis.com", "youtube.com")),
    ("paypal", ("paypal.com",)),
    ("amazon", ("amazon.com", "amazon.in", "aws.amazon.com")),
    ("apple", ("apple.com", "icloud.com")),
    ("github", ("github.com", "githubusercontent.com")),
    ("uidai", ("uidai.gov.in", "myaadhaar.uidai.gov.in")),
    ("sbi", ("sbi.co.in", "onlinesbi.sbi", "bank.sbi")),
    ("hdfc", ("hdfcbank.com",)),
    ("icici", ("icicibank.com",)),
    ("axis", ("axisbank.com",)),
    ("npci", ("npci.org.in",)),
    ("paytm", ("paytm.com",)),
    ("phonepe", ("phonepe.com",)),
)

_HOMOGLYPH_TRANS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def extract_urls_from_text(text: str, limit: int = 8) -> list[str]:
    """Extract unique HTTP(S) URLs from arbitrary text."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_EXTRACT_RE.findall(text or ""):
        cleaned = match.rstrip(".,;:!?\"')")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
            if len(urls) >= limit:
                break
    return urls


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def _is_official_domain(host: str, official_list: tuple[str, ...]) -> bool:
    return any(host == d or host.endswith(f".{d}") for d in official_list)


def is_any_official_domain(host: str) -> bool:
    """Return True when host belongs to any allowlisted official brand/government domain."""
    clean_host = host.strip().lower().rstrip(".")
    return any(_is_official_domain(clean_host, doms) for _, doms in LEGIT_BRAND_DOMAINS)


def detect_brand_typosquatting(host: str) -> dict[str, Any] | None:
    """Detect lookalike/typosquatted domains impersonating trusted banking, Aadhaar, or tech portals."""
    clean_host = host.strip().lower().rstrip(".")
    if not clean_host or "." not in clean_host or is_any_official_domain(clean_host):
        return None

    labels = clean_host.split(".")
    is_two_part_tld = len(labels) >= 3 and labels[-2] in ("co", "gov", "org", "ac", "net") and len(labels[-1]) == 2
    reg_idx = -3 if is_two_part_tld else -2
    registrable = ".".join(labels[reg_idx:]) if len(labels) >= abs(reg_idx) else clean_host
    base_label = labels[reg_idx] if len(labels) >= abs(reg_idx) else labels[0]
    normalized_base = base_label.translate(_HOMOGLYPH_TRANS).replace("rn", "m").replace("vv", "w")

    for brand, official_domains in LEGIT_BRAND_DOMAINS:
        if brand in clean_host and len(brand) >= 3:
            return {
                "brand": brand,
                "official": official_domains[0],
                "reason": f"Domain '{clean_host}' embeds trusted brand '{brand}' outside official '{official_domains[0]}'.",
            }
        if len(brand) >= 4:
            dist_raw = _levenshtein(base_label, brand)
            dist_norm = _levenshtein(normalized_base, brand)
            if 0 < min(dist_raw, dist_norm) <= 1 or (normalized_base == brand and registrable not in official_domains):
                return {
                    "brand": brand,
                    "official": official_domains[0],
                    "reason": f"Homoglyph/typosquat lookalike domain '{clean_host}' mimicking '{official_domains[0]}'.",
                }
    return None


def _label_shannon_entropy(label: str) -> float:
    if not label:
        return 0.0
    freq: dict[str, int] = {}
    for ch in label:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(label)
    return round(-sum((c / n) * math.log2(c / n) for c in freq.values()), 3)


def detect_dns_tunneling_indicator(host: str) -> dict[str, Any] | None:
    """Flag unusually long, high-entropy DNS subdomain labels indicative of DNS exfiltration/tunneling (T1071.004)."""
    clean_host = host.strip().lower().rstrip(".")
    if not clean_host or "." not in clean_host or is_any_official_domain(clean_host):
        return None
    labels = clean_host.split(".")
    if len(labels) < 3:
        return None
    sub_labels = labels[:-2]
    max_len = max((len(lbl) for lbl in sub_labels), default=0)
    combined_sub = "".join(sub_labels)
    ent = _label_shannon_entropy(combined_sub)
    if (max_len >= 28 and ent >= 3.5) or (len(combined_sub) >= 42 and ent >= 3.7):
        return {
            "subdomain_length": len(combined_sub),
            "max_label_length": max_len,
            "entropy": ent,
            "reason": f"Encoded/high-entropy DNS subdomain (len={len(combined_sub)}, entropy={ent}) matches DNS tunneling indicator (T1071.004).",
        }
    return None


def analyze_url_static(url_input: str) -> dict[str, Any]:
    """Run local deterministic phishing, spoofing, SSRF, and payload link rules."""
    raw = url_input.strip()
    lower = raw.lower()
    decoded = unquote(raw)
    findings: list[dict[str, Any]] = []

    if lower.startswith(("javascript:", "vbscript:", "data:text/html")):
        findings.append(
            {
                "rule_id": "link_active_script_scheme",
                "category": "XSS / Script Execution Link",
                "severity": "critical",
                "points": 90,
                "title": "Executable script URI scheme detected",
                "detail": "Link uses javascript:, vbscript:, or data:text/html instead of safe https:// navigation.",
            }
        )
    elif lower.startswith(("file://", "\\\\")):
        findings.append(
            {
                "rule_id": "link_local_unc_smb_leak",
                "category": "NTLM / Local File Exfiltration Link",
                "severity": "high",
                "points": 72,
                "title": "Local file:// or UNC SMB share link",
                "detail": "UNC/file links can trigger SMB NTLM hash theft or unsafe local file execution.",
            }
        )

    parsed = urlparse(
        raw if "://" in raw or lower.startswith(("javascript:", "vbscript:", "data:", "file:", "\\\\")) else f"https://{raw}"
    )
    host = (parsed.hostname or "").lower()
    path_q = f"{parsed.path or ''} {parsed.query or ''}".lower()

    if "@" in (parsed.netloc or ""):
        findings.append(
            {
                "rule_id": "link_userinfo_at_spoof",
                "category": "Phishing / Authority Spoofing",
                "severity": "critical",
                "points": 85,
                "title": "URL contains '@' authority trick to mask real destination",
                "detail": f"Actual target host is '{host or 'hidden'}' behind the '@' delimiter.",
            }
        )

    if host in ("169.254.169.254", "metadata.google.internal") or host.startswith("169.254."):
        findings.append(
            {
                "rule_id": "link_cloud_imds_ssrf",
                "category": "SSRF / Cloud Credential Theft",
                "severity": "critical",
                "points": 92,
                "title": "Cloud instance metadata SSRF target",
                "detail": "Targets cloud metadata service IP/host to harvest IAM credentials.",
            }
        )
    elif host and (IPV4_HOST_RE.match(host) or host.startswith("0x")):
        findings.append(
            {
                "rule_id": "link_raw_ip_host",
                "category": "Suspicious Direct-IP Host",
                "severity": "high",
                "points": 62,
                "title": f"URL connects directly to raw/obfuscated IP ({host})",
                "detail": "Direct IP URLs often host staging C2 payloads without legitimate domain identity.",
            }
        )

    if "xn--" in host:
        findings.append(
            {
                "rule_id": "link_punycode_homograph",
                "category": "Phishing / IDN Homograph",
                "severity": "high",
                "points": 70,
                "title": "Internationalized Punycode (xn--) domain detected",
                "detail": f"Domain '{host}' may use lookalike Unicode characters to impersonate trusted sites.",
            }
        )

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        findings.append(
            {
                "rule_id": "link_high_risk_tld",
                "category": "Suspicious Phishing / Malware TLD",
                "severity": "medium",
                "points": 45,
                "title": f"High-abuse domain extension in '{host}'",
                "detail": "Domain uses a TLD frequently associated with phishing campaigns or malware droppers.",
            }
        )

    if host and not is_any_official_domain(host) and any(brand in path_q or brand in host.split(".")[0] for brand in PHISHING_BRAND_HINTS):
        if host.count(".") >= 3 or any(host.endswith(tld) for tld in SUSPICIOUS_TLDS) or IPV4_HOST_RE.match(host):
            findings.append(
                {
                    "rule_id": "link_brand_impersonation",
                    "category": "Phishing / Brand Impersonation",
                    "severity": "high",
                    "points": 72,
                    "title": "Suspected login/brand impersonation URL",
                    "detail": f"Trusted brand/auth keyword combined with untrusted host structure '{host}'.",
                }
            )

    clean_path = (parsed.path or "").lower()
    if clean_path.endswith(DANGEROUS_LINK_EXTS):
        findings.append(
            {
                "rule_id": "link_executable_payload_download",
                "category": "Malware Payload Download Link",
                "severity": "critical",
                "points": 84,
                "title": "Direct executable or script download link",
                "detail": f"URL points directly to a dangerous file download path ({parsed.path}).",
            }
        )

    if URL_ATTACK_PARAM_RE.search(decoded):
        findings.append(
            {
                "rule_id": "link_embedded_exploit_query",
                "category": "Web Attack / Injection URL",
                "severity": "high",
                "points": 68,
                "title": "URL contains embedded script, SQLi, traversal, or shell command payload",
                "detail": "Malicious query/fragment parameter detected in link.",
            }
        )

    if parsed.scheme == "http" and any(k in lower for k in ("login", "password", "otp", "aadhaar", "bank")):
        findings.append(
            {
                "rule_id": "link_insecure_http_credentials",
                "category": "Insecure Transport / Phishing",
                "severity": "medium",
                "points": 42,
                "title": "Sensitive authentication/banking link uses unencrypted HTTP",
                "detail": "Legitimate credential flows require HTTPS encryption.",
            }
        )

    typo = detect_brand_typosquatting(host)
    if typo is not None:
        findings.append(
            {
                "rule_id": "link_brand_typosquatting",
                "category": "Phishing / Lookalike Domain",
                "severity": "critical",
                "points": 86,
                "title": f"Brand impersonation / typosquatting ({typo['brand']})",
                "detail": typo["reason"],
            }
        )

    dns_tun = detect_dns_tunneling_indicator(host)
    if dns_tun is not None:
        findings.append(
            {
                "rule_id": "link_dns_tunneling_indicator",
                "category": "DNS Tunneling / Covert Exfiltration",
                "severity": "high",
                "points": 74,
                "title": "Suspected DNS tunneling / encoded subdomain exfiltration",
                "detail": dns_tun["reason"],
            }
        )

    max_pts = max((int(f["points"]) for f in findings), default=0)
    extra = min(15, max(0, len(findings) - 1) * 6) if findings else 0
    score = min(100, max_pts + extra)
    return {
        "url": raw[:500],
        "host": host or "(none)",
        "scheme": parsed.scheme or "unknown",
        "findings": findings,
        "threat_score": score,
    }
