"""Safe file write stabilization and text/metadata extraction for TXT, PDF, DOCX, CSV."""

import csv
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import time
from typing import Any

from docx import Document
from pypdf import PdfReader

SUPPORTED_EXTENSIONS = {".txt", ".csv", ".pdf", ".docx"}
DIGIT_RUN_RE = re.compile(r"\b\d{4,}\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")


@dataclass(frozen=True)
class ExtractionResult:
    """Metadata and redacted summary produced locally without shipping raw documents."""

    file_name: str
    file_ext: str
    file_size_bytes: int
    file_sha256: str
    extraction_status: str
    char_count: int
    word_count: int
    redacted_excerpt: str | None
    metadata: dict[str, Any] = field(default_factory=dict)


def wait_for_file_ready(
    file_path: Path,
    timeout_seconds: float = 4.0,
    poll_interval: float = 0.15,
) -> bool:
    """Wait until a newly created/modified/moved file stops growing and is readable.

    This avoids reading partial buffers while Windows Explorer or another process
    is still copying or flushing bytes to disk.
    """
    deadline = time.monotonic() + timeout_seconds
    last_state: tuple[int, int] | None = None
    stable_checks = 0

    while time.monotonic() <= deadline:
        try:
            if not file_path.exists() or not file_path.is_file():
                time.sleep(poll_interval)
                continue
            stat = file_path.stat()
            current_state = (stat.st_size, stat.st_mtime_ns)
            with file_path.open("rb") as handle:
                handle.read(1)
        except OSError:
            stable_checks = 0
            time.sleep(poll_interval)
            continue

        if last_state is not None and current_state == last_state:
            stable_checks += 1
            if stable_checks >= 2:
                return True
        else:
            stable_checks = 0
        last_state = current_state
        time.sleep(poll_interval)

    return file_path.exists() and file_path.is_file()


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def redact_preview(text: str, max_chars: int = 160) -> str | None:
    """Produce a bounded, masked preview so raw PII/secrets are never sent upstream."""
    cleaned = " ".join(text.split())
    if not cleaned:
        return None
    masked = PAN_RE.sub("[REDACTED_PAN]", cleaned)
    masked = IFSC_RE.sub("[REDACTED_IFSC]", masked)
    masked = DIGIT_RUN_RE.sub("[REDACTED_NUM]", masked)
    masked = EMAIL_RE.sub("[REDACTED_EMAIL]", masked)
    return masked[:max_chars]


def _extract_txt(file_path: Path) -> tuple[str, dict[str, Any]]:
    raw_bytes = file_path.read_bytes()
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    line_count = len(text.splitlines())
    return text, {"line_count": line_count}


def _extract_csv(file_path: Path) -> tuple[str, dict[str, Any]]:
    rows: list[str] = []
    row_count = 0
    column_count = 0
    with file_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        for idx, row in enumerate(reader):
            row_count += 1
            if idx == 0:
                column_count = len(row)
            rows.append(" ".join(cell.strip() for cell in row if cell.strip()))
    return "\n".join(rows), {"row_count": row_count, "column_count": column_count}


def _extract_pdf(file_path: Path) -> tuple[str, dict[str, Any]]:
    reader = PdfReader(str(file_path))
    pages_text: list[str] = []
    for page in reader.pages:
        pages_text.append(page.extract_text() or "")
    return "\n".join(pages_text), {"page_count": len(reader.pages)}


def _extract_docx(file_path: Path) -> tuple[str, dict[str, Any]]:
    doc = Document(str(file_path))
    paragraphs = [p.text for p in doc.paragraphs if p.text]
    table_cells: list[str] = []
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text.strip():
                    table_cells.append(cell.text.strip())
    combined = "\n".join(paragraphs + table_cells)
    return combined, {
        "paragraph_count": len(paragraphs),
        "table_count": len(doc.tables),
    }


def extract_document_text_and_summary(
    file_path: Path, max_preview_chars: int = 160
) -> tuple[ExtractionResult, str]:
    """Extract file metadata, bounded redacted summary, and local-only raw text.

    Callers must never send the returned raw text over the network; it exists only
    for local on-device PII and TF-IDF inspection.
    """
    file_name = file_path.name
    file_ext = file_path.suffix.lower()
    file_size = file_path.stat().st_size
    file_sha256 = compute_sha256(file_path)

    if file_ext not in SUPPORTED_EXTENSIONS:
        return (
            ExtractionResult(
                file_name=file_name,
                file_ext=file_ext,
                file_size_bytes=file_size,
                file_sha256=file_sha256,
                extraction_status="unsupported_extension",
                char_count=0,
                word_count=0,
                redacted_excerpt=None,
                metadata={},
            ),
            "",
        )

    try:
        if file_ext == ".txt":
            text, extra_meta = _extract_txt(file_path)
        elif file_ext == ".csv":
            text, extra_meta = _extract_csv(file_path)
        elif file_ext == ".pdf":
            text, extra_meta = _extract_pdf(file_path)
        else:
            text, extra_meta = _extract_docx(file_path)
    except Exception as exc:
        return (
            ExtractionResult(
                file_name=file_name,
                file_ext=file_ext,
                file_size_bytes=file_size,
                file_sha256=file_sha256,
                extraction_status=f"error:{type(exc).__name__}",
                char_count=0,
                word_count=0,
                redacted_excerpt=None,
                metadata={"error_detail": str(exc)[:180]},
            ),
            "",
        )

    stripped = text.strip()
    if not stripped:
        return (
            ExtractionResult(
                file_name=file_name,
                file_ext=file_ext,
                file_size_bytes=file_size,
                file_sha256=file_sha256,
                extraction_status="empty",
                char_count=0,
                word_count=0,
                redacted_excerpt=None,
                metadata=extra_meta,
            ),
            "",
        )

    return (
        ExtractionResult(
            file_name=file_name,
            file_ext=file_ext,
            file_size_bytes=file_size,
            file_sha256=file_sha256,
            extraction_status="extracted",
            char_count=len(stripped),
            word_count=len(stripped.split()),
            redacted_excerpt=redact_preview(stripped, max_chars=max_preview_chars),
            metadata=extra_meta,
        ),
        stripped,
    )


def extract_document_summary(file_path: Path, max_preview_chars: int = 160) -> ExtractionResult:
    """Extract file metadata and bounded redacted text statistics locally."""
    summary, _ = extract_document_text_and_summary(
        file_path, max_preview_chars=max_preview_chars
    )
    return summary
