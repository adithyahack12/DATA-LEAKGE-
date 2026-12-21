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
EICAR_SIGNATURE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

EXECUTABLE_EXTS = frozenset(
    {
        ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".lnk", ".reg",
        ".com", ".pif", ".jar", ".apk", ".iso", ".img", ".sys", ".cpl",
    }
)
DOCUMENT_EXTS = frozenset({".pdf", ".docx", ".doc", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".rtf", ".txt", ".csv"})
BENIGN_DOC_EXTS = frozenset({".txt", ".csv", ".pdf", ".docx", ".xlsx", ".pptx", ".png", ".jpg", ".jpeg", ".gif"})
HIGH_ENTROPY_SKIP_MAGIC = frozenset({"zip_or_ooxml", "pdf", "png", "jpeg", "gif", "rar", "7z"})

DIGIT_RUN_RE = re.compile(r"\b\d{4,}\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")
DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|txt|csv|jpe?g|png|gif|zip)\.(exe|scr|bat|cmd|ps1|vbs|vbe|js|hta|com|pif|msi|lnk)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PatternRule:
    """Deterministic threat/attack detection rule."""

    rule_id: str
    category: str
    severity: str
    points: int
    title: str
    detail: str
    regex: re.Pattern[str]


THREAT_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        rule_id="ransomware_shadow_wipe",
        category="Ransomware / Recovery Tampering",
        severity="critical",
        points=85,
        title="Shadow copy / backup deletion command",
        detail="Attempts to disable Windows recovery or delete Volume Shadow Copies.",
        regex=re.compile(
            r"(vssadmin(\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+(catalog|systemstatebackup)|"
            r"bcdedit\s+/set\s+\{default\}\s+recoveryenabled\s+no|wmic\s+shadowcopy\s+delete)",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="powershell_obfuscated_cradle",
        category="Script / LOLBin Attack",
        severity="critical",
        points=78,
        title="Obfuscated PowerShell or remote download cradle",
        detail="Contains encoded commands, Invoke-Expression, or web download execution primitives.",
        regex=re.compile(
            r"(powershell(\.exe)?[^\n]{0,80}(-enc\b|-encodedcommand\b)|"
            r"(iex|invoke-expression)\s*\(|frombase64string\s*\(|"
            r"net\.webclient|downloadstring\s*\(|downloadfile\s*\(|"
            r"certutil(\.exe)?\s+-urlcache|bitsadmin(\.exe)?\s+/transfer|"
            r"mshta(\.exe)?\s+https?://|regsvr32(\.exe)?\s+/s\s+/u\s+/i:)",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="reverse_shell_payload",
        category="Remote Access / Reverse Shell",
        severity="critical",
        points=85,
        title="Reverse shell or remote socket execution",
        detail="Detected interactive shell redirection to a network socket.",
        regex=re.compile(
            r"(bash\s+-i\s+>&\s*/dev/tcp/|/bin/(ba)?sh\s+-i|"
            r"\bnc(at)?\b[^\n]{0,40}\s+-e\s+/bin/(ba)?sh|"
            r"mkfifo\s+/tmp/|import\s+socket\s*,\s*subprocess)",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="pe_process_injection_api",
        category="Malware / Process Injection",
        severity="high",
        points=45,
        title="Suspicious process injection / memory API references",
        detail="Contains Windows API symbols commonly used for DLL/shellcode injection or hooking.",
        regex=re.compile(
            r"\b(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|"
            r"QueueUserAPC|SetWindowsHookEx|URLDownloadToFile|WinExec|ShellExecuteA|"
            r"ShellExecuteW|IsDebuggerPresent|CryptEncrypt)\b"
        ),
    ),
    PatternRule(
        rule_id="web_xss_payload",
        category="Web Attack / XSS",
        severity="high",
        points=55,
        title="Cross-Site Scripting (XSS) payload detected",
        detail="Embedded executable HTML/JavaScript event handlers or script injection tags.",
        regex=re.compile(
            r"(<script\b[^>]*>[\s\S]{0,300}?</script>|"
            r"\bon(error|load|mouseover|focus)\s*=\s*['\"]?[^'\">]*(alert|eval|fetch|document\.cookie)|"
            r"javascript:\s*(alert|eval|fetch|document\.))",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="sqli_attack_payload",
        category="Injection / SQL Attack",
        severity="high",
        points=55,
        title="SQL Injection (SQLi) exploit string",
        detail="Contains union-select, destructive SQL commands, or xp_cmdshell execution.",
        regex=re.compile(
            r"(\bunion\s+(all\s+)?select\b|\bor\s+1\s*=\s*1\s*(--|#)|"
            r";\s*drop\s+table\b|\bxp_cmdshell\b|\binto\s+outfile\b)",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="xxe_ssrf_payload",
        category="Exploit / XXE or Cloud Metadata SSRF",
        severity="high",
        points=60,
        title="XXE entity injection or cloud metadata SSRF",
        detail="Attempts local file entity disclosure or cloud IMDS credential theft.",
        regex=re.compile(
            r"(<!ENTITY\s+\w+\s+(SYSTEM|PUBLIC)\s+['\"]file://|"
            r"http://169\.254\.169\.254/latest/meta-data)",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="obfuscated_dynamic_eval",
        category="Obfuscated Code / Dropper",
        severity="high",
        points=50,
        title="Encoded dynamic code execution",
        detail="Combines base64 decoding directly inside eval()/exec() execution.",
        regex=re.compile(
            r"(eval\s*\(\s*atob\s*\(|exec\s*\(\s*base64\.b64decode\s*\(|"
            r"Function\s*\(\s*atob\s*\()",
            re.IGNORECASE,
        ),
    ),
    PatternRule(
        rule_id="secret_private_key_leak",
        category="Credential / Secret Exposure",
        severity="high",
        points=62,
        title="Hardcoded private key or cloud access token",
        detail="Detected PEM private key block or AWS/GitHub secret token inside file.",
        regex=re.compile(
            r"(-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----|"
            r"\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b)"
        ),
    ),
)


def detect_magic_type(data: bytes) -> tuple[str, str]:
    """Identify the real binary/container signature from file header bytes."""
    if not data:
        return "empty", "Empty file"
    if data.startswith(b"MZ"):
        return "pe_executable", "Windows PE Executable / DLL (MZ)"
    if data.startswith(b"\x7fELF"):
        return "elf_executable", "Linux ELF Binary"
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "macho_executable", "macOS Mach-O Binary"
    if data.startswith(b"%PDF-"):
        return "pdf", "PDF Document"
    if data.startswith(b"PK\x03\x04"):
        return "zip_or_ooxml", "ZIP / Office OpenXML Archive"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2_legacy", "Legacy Microsoft Office OLE2 Binary"
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar", "RAR Archive"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z", "7-Zip Archive"
    if data.lstrip().startswith(b"{\\rtf"):
        return "rtf", "Rich Text Format (RTF)"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "PNG Image"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg", "JPEG Image"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif", "GIF Image"
    if data.startswith(b"#!"):
        return "script_shebang", "Executable Script (#!)"
    printable = sum(1 for b in data[:1024] if 32 <= b <= 126 or b in (9, 10, 13))
    if printable / max(1, min(len(data), 1024)) >= 0.85:
        return "text", "Plain Text / Source File"
    return "binary_unknown", "Unknown Binary Payload"


def shannon_entropy(data: bytes) -> float:
    """Compute byte-level Shannon entropy in bits/byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    sample = data[:131072]
    counts = [0] * 256
    for byte in sample:
        counts[byte] += 1
    total = len(sample)
    entropy = 0.0
    for cnt in counts:
        if cnt:
            p = cnt / total
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def _redact_text_preview(text: str, max_chars: int = 200) -> str | None:
    """Mask sensitive numbers, emails, PANs, and secret tokens in preview text."""
    cleaned = " ".join(text.split())
    if not cleaned:
        return None
    masked = PAN_RE.sub("[REDACTED_PAN]", cleaned)
    masked = DIGIT_RUN_RE.sub("[REDACTED_NUM]", masked)
    masked = EMAIL_RE.sub("[REDACTED_EMAIL]", masked)
    masked = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*", "[REDACTED_PRIVATE_KEY]", masked)
    return masked[:max_chars]


def _inspect_ooxml_or_zip(data: bytes, file_ext: str) -> tuple[str, list[dict[str, Any]]]:
    """Extract DOCX paragraphs if applicable and inspect ZIP entries for macros/executables."""
    findings: list[dict[str, Any]] = []
    extracted_parts: list[str] = []

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = zf.namelist()
            for name in names:
                lower_name = name.lower()
                if lower_name.endswith("vbaproject.bin"):
                    findings.append(
                        {
                            "rule_id": "office_vba_macro",
                            "category": "Document Macro / Active Exploit",
                            "severity": "critical",
                            "points": 78,
                            "title": "Embedded Office VBA Macro (vbaProject.bin)",
                            "detail": f"Archive entry '{name}' contains executable VBA macro code.",
                        }
                    )
                if Path(lower_name).suffix in EXECUTABLE_EXTS:
                    findings.append(
                        {
                            "rule_id": "zip_embedded_executable",
                            "category": "Malware / Dropper Archive",
                            "severity": "high",
                            "points": 65,
                            "title": "Executable payload inside archive/document",
                            "detail": f"Embedded executable file '{name}' detected inside container.",
                        }
                    )
                if lower_name.endswith(".rels"):
                    rel_xml = zf.read(name)[:65536].decode("utf-8", errors="ignore")
                    if 'TargetMode="External"' in rel_xml or "TargetMode='External'" in rel_xml:
                        findings.append(
                            {
                                "rule_id": "office_external_template_link",
                                "category": "Document Exploit / Template Injection",
                                "severity": "high",
                                "points": 60,
                                "title": "External remote relationship link inside Office XML",
                                "detail": f"Relationship '{name}' references an external remote URL (template/SMB injection vector).",
                            }
                        )
    except zipfile.BadZipFile:
        findings.append(
            {
                "rule_id": "malformed_zip_container",
                "category": "Malformed Container",
                "severity": "medium",
                "points": 45,
                "title": "Corrupted or spoofed ZIP/Office header",
                "detail": "File starts with PK zip signature but failed structural archive parsing.",
            }
        )
        return "", findings

    if file_ext in (".docx", ".docm"):
        try:
            from docx import Document

            doc = Document(io.BytesIO(data))
            extracted_parts.extend(p.text for p in doc.paragraphs if p.text)
            for tbl in doc.tables:
                for row in tbl.rows:
                    for cell in row.cells:
                        if cell.text.strip():
                            extracted_parts.append(cell.text.strip())
        except Exception:
            pass

    return "\n".join(extracted_parts), findings


def _extract_pdf_text_and_threats(data: bytes) -> tuple[str, list[dict[str, Any]]]:
    """Extract PDF text in-memory and inspect dangerous PDF actions/JavaScript tags."""
    findings: list[dict[str, Any]] = []
    raw_head = data[:524288].decode("latin-1", errors="ignore")
    pdf_indicators = [
        ("/JavaScript", "critical", 75, "PDF Embedded JavaScript (/JavaScript)"),
        ("/JS", "high", 65, "PDF JavaScript Action (/JS)"),
        ("/Launch", "critical", 82, "PDF External Program Launch Action (/Launch)"),
        ("/OpenAction", "high", 52, "PDF Auto-Execute OpenAction (/OpenAction)"),
        ("/AA", "medium", 42, "PDF Additional Trigger Action (/AA)"),
        ("/EmbeddedFile", "medium", 40, "PDF Embedded File Payload (/EmbeddedFile)"),
    ]
    matched_tags: list[str] = []
    max_pts = 0
    max_sev = "low"
    for tag, sev, pts, label in pdf_indicators:
        if re.search(rf"{re.escape(tag)}\b", raw_head):
            matched_tags.append(label)
            max_pts = max(max_pts, pts)
            if sev == "critical" or (sev == "high" and max_sev != "critical") or max_sev == "low":
                max_sev = sev

    if matched_tags:
        findings.append(
            {
                "rule_id": "pdf_active_exploit_tags",
                "category": "PDF Active Exploit / Script",
                "severity": max_sev,
                "points": max_pts,
                "title": "Suspicious active action tags inside PDF",
                "detail": "Detected: " + ", ".join(matched_tags),
            }
        )

    text_chunks: list[str] = []
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        for page in reader.pages[:25]:
            text_chunks.append(page.extract_text() or "")
    except Exception:
        pass
    return "\n".join(text_chunks), findings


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

    sha256 = hashlib.sha256(data).hexdigest()
    magic_type, magic_label = detect_magic_type(data)
    entropy = shannon_entropy(data)

    findings: list[dict[str, Any]] = []
    extracted_text = ""

    # 1. Exact EICAR Standard Antivirus Test signature check
    if EICAR_SIGNATURE in data:
        findings.append(
            {
                "rule_id": "malware_eicar_test_signature",
                "category": "Virus / Malware Signature",
                "severity": "critical",
                "points": 100,
                "title": "EICAR-Standard-Antivirus-Test Signature Detected",
                "detail": "Matched industry-standard EICAR malware test signature (Win.Test.EICAR_HDB-1).",
            }
        )

    # 2. Double extension & extension masquerading attacks
    if DOUBLE_EXT_RE.search(clean_name):
        findings.append(
            {
                "rule_id": "double_extension_masquerading",
                "category": "Masquerading Attack",
                "severity": "critical",
                "points": 88,
                "title": f"Double-extension executable masquerading ({clean_name})",
                "detail": "Disguises an executable payload behind a document/image filename extension.",
            }
        )

    if magic_type in ("pe_executable", "elf_executable", "macho_executable") and file_ext in BENIGN_DOC_EXTS:
        findings.append(
            {
                "rule_id": "binary_extension_mismatch",
                "category": "Executable / Spoofing Attack",
                "severity": "critical",
                "points": 92,
                "title": f"File extension spoofing: '{file_ext}' contains {magic_label}",
                "detail": "Real binary header does not match declared safe document/image extension.",
            }
        )
    elif magic_type in ("pe_executable", "elf_executable", "macho_executable"):
        findings.append(
            {
                "rule_id": "native_executable_binary",
                "category": "Executable Binary",
                "severity": "high",
                "points": 62,
                "title": f"Native executable binary uploaded ({magic_label})",
                "detail": "Executable binaries require sandbox/signing verification before execution.",
            }
        )
    elif file_ext in EXECUTABLE_EXTS:
        findings.append(
            {
                "rule_id": "dangerous_script_or_executable_ext",
                "category": "High-Risk Executable / Script Type",
                "severity": "high",
                "points": 58,
                "title": f"Potentially dangerous executable/script extension ({file_ext})",
                "detail": "File type can execute system commands directly on Windows endpoints.",
            }
        )

    # 3. Extract container text & inspect PDF/OOXML/RTF active payloads
    if magic_type == "zip_or_ooxml":
        extracted_text, zip_findings = _inspect_ooxml_or_zip(data, file_ext)
        findings.extend(zip_findings)
    elif magic_type == "pdf" or file_ext == ".pdf":
        extracted_text, pdf_findings = _extract_pdf_text_and_threats(data)
        findings.extend(pdf_findings)
    elif magic_type == "rtf" or file_ext == ".rtf":
        rtf_text = data[:524288].decode("latin-1", errors="ignore")
        if "\\objdata" in rtf_text or "\\objemb" in rtf_text:
            findings.append(
                {
                    "rule_id": "rtf_embedded_ole_object",
                    "category": "Document Exploit / OLE Object",
                    "severity": "high",
                    "points": 68,
                    "title": "Embedded OLE object payload in RTF (CVE vector)",
                    "detail": "RTF contains \\objdata / \\objemb markers often abused for Office equation/OLE exploits.",
                }
            )
        extracted_text = rtf_text

    # 4. Decode inspectable text / strings for pattern rules and ML checks
    latin_strings = data[:1048576].decode("utf-8", errors="ignore")
    binary_ascii_runs = " ".join(
        m.decode("ascii", errors="ignore")
        for m in re.findall(rb"[\x20-\x7e]{5,}", data[:1048576])
    )
    combined_scan_text = "\n".join(p for p in (extracted_text, latin_strings, binary_ascii_runs) if p)
    if not extracted_text and magic_type in ("text", "script_shebang"):
        extracted_text = latin_strings[:200000]

    for rule in THREAT_RULES:
        if rule.regex.search(combined_scan_text):
            findings.append(
                {
                    "rule_id": rule.rule_id,
                    "category": rule.category,
                    "severity": rule.severity,
                    "points": rule.points,
                    "title": rule.title,
                    "detail": rule.detail,
                }
            )

    # 5. Packed / Encrypted binary entropy heuristic
    if entropy >= 7.25 and magic_type not in HIGH_ENTROPY_SKIP_MAGIC and size_bytes >= 256:
        findings.append(
            {
                "rule_id": "high_entropy_packed_payload",
                "category": "Obfuscated / Packed Binary",
                "severity": "medium",
                "points": 48,
                "title": f"High Shannon entropy ({entropy}/8.0 bits) suggests packing/encryption",
                "detail": "Obfuscated or packed binary sections can hide malware payloads from static inspection.",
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
    intel_sources = ["Static Malware & Attack Rules", "Magic/Entropy & Container Inspector", "Presidio Indian PII + TF-IDF ML"]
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
