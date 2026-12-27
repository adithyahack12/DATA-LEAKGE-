"""Real-world threat intelligence, brand typosquatting, DNS/TLS inspection, and URL extraction."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import sys
from typing import Any

import httpx

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.url_rules import (  # noqa: E402
    detect_brand_typosquatting,
    extract_urls_from_text,
    is_any_official_domain,
)


def should_run_live_network_intel(requested: bool = True, configured: bool = True) -> bool:
    """Only perform live DNS/TLS/Threat-Intel queries when enabled and not inside default unit tests."""
    if not requested or not configured:
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    return True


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


def fetch_urlhaus_recent_feed(
    limit: int = 40,
    *,
    client: httpx.Client | None = None,
) -> list[dict[str, str]]:
    """Fetch recent active malicious URLs from abuse.ch URLhaus for offline IOC caching."""
    url = f"https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{max(5, min(100, limit))}/"
    try:
        if client is not None:
            resp = client.get(url, timeout=4.0)
        else:
            with httpx.Client(timeout=4.0) as hc:
                resp = hc.get(url)
        if resp.status_code != 200:
            return []
        body = resp.json()
        out: list[dict[str, str]] = []
        for item in body.get("urls") or []:
            u = str(item.get("url") or "").strip()
            h = str(item.get("host") or "").strip().lower()
            threat = str(item.get("threat") or "malware_download")
            if u:
                out.append({"ioc_type": "url", "ioc_value": u[:500], "malware_family": threat, "source": "abuse.ch URLhaus"})
            if h:
                out.append({"ioc_type": "domain", "ioc_value": h[:255], "malware_family": threat, "source": "abuse.ch URLhaus"})
        return out
    except Exception:
        return []


def fetch_malwarebazaar_recent_hashes(
    limit: int = 40,
    *,
    client: httpx.Client | None = None,
) -> list[dict[str, str]]:
    """Fetch recent malware SHA-256 hashes from abuse.ch MalwareBazaar for offline protection."""
    try:
        payload = {"query": "get_recent", "selector": "100"}
        if client is not None:
            resp = client.post("https://mb-api.abuse.ch/api/v1/", data=payload, timeout=4.0)
        else:
            with httpx.Client(timeout=4.0) as hc:
                resp = hc.post("https://mb-api.abuse.ch/api/v1/", data=payload)
        if resp.status_code != 200:
            return []
        body = resp.json()
        out: list[dict[str, str]] = []
        for sample in (body.get("data") or [])[:limit]:
            sha = str(sample.get("sha256_hash") or "").strip().lower()
            sig = str(sample.get("signature") or sample.get("file_type") or "Malware Sample")
            if len(sha) == 64:
                out.append({"ioc_type": "sha256", "ioc_value": sha, "malware_family": sig, "source": "abuse.ch MalwareBazaar"})
        return out
    except Exception:
        return []


def fetch_cisa_kev_vulnerabilities(
    limit: int = 25,
    *,
    client: httpx.Client | None = None,
) -> list[dict[str, str]]:
    """Fetch recent Known Exploited Vulnerabilities (KEV) from CISA's official catalog."""
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        if client is not None:
            resp = client.get(url, timeout=4.5)
        else:
            with httpx.Client(timeout=4.5) as hc:
                resp = hc.get(url)
        if resp.status_code != 200:
            return []
        body = resp.json()
        vulns = list(body.get("vulnerabilities") or [])
        vulns.sort(key=lambda v: str(v.get("dateAdded") or ""), reverse=True)
        out: list[dict[str, str]] = []
        for v in vulns[:limit]:
            cve = str(v.get("cveID") or "").strip().upper()
            vendor = str(v.get("vendorProject") or "").strip()
            product = str(v.get("product") or "").strip()
            name = str(v.get("vulnerabilityName") or "Known Exploited Vulnerability").strip()
            if cve:
                out.append(
                    {
                        "ioc_type": "cve",
                        "ioc_value": cve,
                        "malware_family": f"{vendor} {product}: {name}"[:160],
                        "source": "CISA KEV Catalog",
                    }
                )
        return out
    except Exception:
        return []


def fetch_openphish_feed(
    limit: int = 35,
    *,
    client: httpx.Client | None = None,
) -> list[dict[str, str]]:
    """Fetch recent verified phishing URLs from OpenPhish community feed cleanly."""
    url = "https://openphish.com/feed.txt"
    try:
        if client is not None:
            resp = client.get(url, timeout=4.0)
        else:
            with httpx.Client(timeout=4.0) as hc:
                resp = hc.get(url)
        if resp.status_code != 200:
            return []
        raw_txt = resp.text or ""
        if raw_txt.lstrip().startswith("{"):
            return []
        out: list[dict[str, str]] = []
        for ln in raw_txt.splitlines():
            clean = ln.strip()
            if not clean.startswith(("http://", "https://")):
                continue
            host = (urlparse(clean).hostname or "").lower().lstrip("www.")
            out.append({"ioc_type": "url", "ioc_value": clean[:500], "malware_family": "Phishing Campaign", "source": "OpenPhish Feed"})
            if host:
                out.append({"ioc_type": "domain", "ioc_value": host[:255], "malware_family": "Phishing Domain", "source": "OpenPhish Feed"})
            if len(out) >= limit * 2:
                break
        return out
    except Exception:
        return []


def fetch_hibp_recent_breaches(
    limit: int = 20,
    *,
    client: httpx.Client | None = None,
) -> list[dict[str, str]]:
    """Fetch public HaveIBeenPwned recent breach incidents cleanly (no API key required for catalog)."""
    url = "https://haveibeenpwned.com/api/v3/breaches"
    try:
        if client is not None:
            resp = client.get(url, timeout=4.0)
        else:
            with httpx.Client(timeout=4.0) as hc:
                resp = hc.get(url)
        if resp.status_code != 200:
            return []
        items = resp.json()
        if not isinstance(items, list):
            return []
        items.sort(key=lambda b: str(b.get("AddedDate") or ""), reverse=True)
        out: list[dict[str, str]] = []
        for b in items[:limit]:
            dom = str(b.get("Domain") or "").strip().lower()
            title = str(b.get("Title") or b.get("Name") or "Data Breach").strip()
            pwn_cnt = int(b.get("PwnCount") or 0)
            if dom:
                out.append(
                    {
                        "ioc_type": "domain",
                        "ioc_value": dom[:255],
                        "malware_family": f"Data Breach: {title} ({pwn_cnt:,} accounts)"[:160],
                        "source": "HIBP Breach Feed",
                    }
                )
        return out
    except Exception:
        return []


def utc_iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()
