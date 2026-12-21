"""Real-world threat intelligence, brand typosquatting, DNS/TLS inspection, and URL extraction."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import os
import re
import socket
import ssl
from typing import Any

import httpx

URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)

# Genuine high-value brands & government/banking portals frequently impersonated in India & globally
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


def should_run_live_network_intel(requested: bool = True, configured: bool = True) -> bool:
    """Only perform live DNS/TLS/Threat-Intel queries when enabled and not inside default unit tests."""
    if not requested or not configured:
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    return True


def extract_urls_from_text(text: str, limit: int = 8) -> list[str]:
    """Extract unique HTTP(S) URLs from extracted document text."""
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
            ins = prev[j + 1] + 1
            del_c = curr[j] + 1
            sub = prev[j] + (ca != cb)
            curr.append(min(ins, del_c, sub))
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
    if not clean_host or "." not in clean_host:
        return None
    if is_any_official_domain(clean_host):
        return None

    labels = clean_host.split(".")
    is_two_part_tld = len(labels) >= 3 and labels[-2] in ("co", "gov", "org", "ac", "net") and len(labels[-1]) == 2
    reg_idx = -3 if is_two_part_tld else -2
    registrable = ".".join(labels[reg_idx:]) if len(labels) >= abs(reg_idx) else clean_host
    base_label = labels[reg_idx] if len(labels) >= abs(reg_idx) else labels[0]
    normalized_base = base_label.translate(_HOMOGLYPH_TRANS).replace("rn", "m").replace("vv", "w")

    for brand, official_domains in LEGIT_BRAND_DOMAINS:
        # Direct keyword lure in untrusted domain (e.g. sbi-kyc-update.com, verify-uidai-portal.xyz)
        if brand in clean_host and len(brand) >= 3:
            return {
                "brand": brand,
                "official": official_domains[0],
                "reason": f"Domain '{clean_host}' embeds trusted brand '{brand}' outside official '{official_domains[0]}'.",
            }

        # Character-swap/homoglyph typosquatting (e.g. paypa1.com, g00gle.com, micr0soft.com)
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


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        )
    except ValueError:
        return True


def inspect_domain_dns_and_tls(host: str, scheme: str) -> dict[str, Any]:
    """Safely resolve DNS and verify public HTTPS TLS certificate without fetching remote content."""
    clean_host = host.strip().lower().rstrip(".")
    info: dict[str, Any] = {
        "resolved_ips": [],
        "private_ip_blocked": False,
        "dns_failed": False,
        "tls_checked": False,
        "tls_valid": None,
        "tls_issuer": None,
        "tls_expires": None,
        "tls_error": None,
    }
    if not clean_host or clean_host in ("(none)", "localhost"):
        return info

    try:
        socket.setdefaulttimeout(2.0)
        port = 443 if scheme == "https" else 80
        addr_rows = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
        ips = sorted({str(r[4][0]) for r in addr_rows if r[4]})
        info["resolved_ips"] = ips[:5]
    except OSError:
        info["dns_failed"] = True
        return info

    # Enforce strict SSRF guard before opening any TLS socket
    if not ips or any(_is_non_public_ip(ip) for ip in ips):
        info["private_ip_blocked"] = True
        return info

    if scheme != "https":
        return info

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean_host, 443), timeout=2.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = ssock.getpeercert() or {}
                info["tls_checked"] = True
                info["tls_valid"] = True
                issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
                info["tls_issuer"] = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
                info["tls_expires"] = cert.get("notAfter")
    except ssl.SSLCertVerificationError as exc:
        info["tls_checked"] = True
        info["tls_valid"] = False
        info["tls_error"] = str(exc.verify_message or exc)[:180]
    except OSError as exc:
        info["tls_checked"] = True
        info["tls_error"] = str(exc)[:180]
    return info


def lookup_malwarebazaar_hash(
    sha256: str,
    *,
    client: httpx.Client | None = None,
) -> dict[str, Any] | None:
    """Query abuse.ch MalwareBazaar by SHA-256 hash only (no raw file upload)."""
    payload = {"query": "get_info", "hash": sha256}
    try:
        if client is not None:
            resp = client.post("https://mb-api.abuse.ch/api/v1/", data=payload, timeout=2.5)
        else:
            with httpx.Client(timeout=2.5) as hc:
                resp = hc.post("https://mb-api.abuse.ch/api/v1/", data=payload)
        if resp.status_code != 200:
            return None
        body = resp.json()
        if body.get("query_status") == "ok" and body.get("data"):
            sample = body["data"][0]
            return {
                "source": "abuse.ch MalwareBazaar",
                "malware_family": sample.get("signature") or "Known Malware Sample",
                "file_type": sample.get("file_type_mime") or sample.get("file_type") or "",
                "tags": sample.get("tags") or [],
                "first_seen": sample.get("first_seen"),
            }
    except Exception:
        return None
    return None


def lookup_virustotal_hash(
    sha256: str,
    api_key: str,
    *,
    client: httpx.Client | None = None,
) -> dict[str, Any] | None:
    """Query VirusTotal v3 file hash reputation when DLP_VIRUSTOTAL_API_KEY is configured."""
    key = api_key.strip()
    if not key:
        return None
    headers = {"x-apikey": key}
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    try:
        if client is not None:
            resp = client.get(url, headers=headers, timeout=2.5)
        else:
            with httpx.Client(timeout=2.5) as hc:
                resp = hc.get(url, headers=headers)
        if resp.status_code != 200:
            return None
        attrs = ((resp.json().get("data") or {}).get("attributes") or {})
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        if malicious > 0 or suspicious > 0:
            return {
                "source": "VirusTotal v3",
                "malicious_engines": malicious,
                "suspicious_engines": suspicious,
                "threat_label": (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label") or "Detected Malware",
            }
    except Exception:
        return None
    return None


def lookup_urlhaus_url_or_host(
    url: str,
    host: str,
    *,
    client: httpx.Client | None = None,
) -> dict[str, Any] | None:
    """Query abuse.ch URLhaus for malicious distribution URLs or compromised hosts."""
    def _post(endpoint: str, data: dict[str, str]) -> dict[str, Any] | None:
        if client is not None:
            r = client.post(endpoint, data=data, timeout=2.5)
        else:
            with httpx.Client(timeout=2.5) as hc:
                r = hc.post(endpoint, data=data)
        if r.status_code == 200:
            return r.json()
        return None

    try:
        res_u = _post("https://urlhaus-api.abuse.ch/v1/url/", {"url": url})
        if res_u and res_u.get("query_status") == "ok" and res_u.get("url_status") in ("online", "offline"):
            return {
                "source": "abuse.ch URLhaus (URL)",
                "threat": res_u.get("threat") or "malware_download",
                "status": res_u.get("url_status"),
                "tags": res_u.get("tags") or [],
            }
        if host and host != "(none)":
            res_h = _post("https://urlhaus-api.abuse.ch/v1/host/", {"host": host})
            if res_h and res_h.get("query_status") == "ok" and int(res_h.get("url_count") or 0) > 0:
                return {
                    "source": "abuse.ch URLhaus (Host)",
                    "threat": f"{res_h.get('url_count')} malicious URL(s) reported on host",
                    "status": "flagged_host",
                    "tags": [],
                }
    except Exception:
        return None
    return None


def utc_iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()
