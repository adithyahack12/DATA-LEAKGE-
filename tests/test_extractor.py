"""Tests for file write stabilization and TXT, PDF, DOCX, CSV extraction."""

from pathlib import Path
import threading
import time

from docx import Document

from dlp_agent.extractor import extract_document_summary, redact_preview, wait_for_file_ready


def _minimal_pdf_bytes(text: str) -> bytes:
    """Build a tiny valid single-page PDF containing plain ASCII text."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("ascii")
    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        (
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n"
        ),
        (
            f"4 0 obj << /Length {len(stream)} >> stream\n".encode("ascii")
            + stream
            + b"\nendstream endobj\n"
        ),
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        (
            f"trailer << /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def test_extract_txt_and_redaction(tmp_path: Path) -> None:
    target = tmp_path / "sample.txt"
    target.write_text(
        "Synthetic record: user@example.com id 999912345678 approved",
        encoding="utf-8",
    )
    res = extract_document_summary(target)
    assert res.extraction_status == "extracted"
    assert res.word_count > 0
    assert res.redacted_excerpt is not None
    assert "999912345678" not in res.redacted_excerpt
    assert "user@example.com" not in res.redacted_excerpt
    assert "[REDACTED_NUM]" in res.redacted_excerpt
    assert "[REDACTED_EMAIL]" in res.redacted_excerpt


def test_extract_csv(tmp_path: Path) -> None:
    target = tmp_path / "employees.csv"
    target.write_text("name,dept\nAlice,Security\nBob,Engineering\n", encoding="utf-8")
    res = extract_document_summary(target)
    assert res.extraction_status == "extracted"
    assert res.metadata["row_count"] == 3
    assert res.metadata["column_count"] == 2


def test_extract_docx(tmp_path: Path) -> None:
    target = tmp_path / "policy.docx"
    doc = Document()
    doc.add_paragraph("Synthetic confidential handbook")
    doc.save(str(target))

    res = extract_document_summary(target)
    assert res.extraction_status == "extracted"
    assert res.metadata["paragraph_count"] == 1
    assert "Synthetic confidential handbook" in (res.redacted_excerpt or "")


def test_extract_pdf(tmp_path: Path) -> None:
    target = tmp_path / "summary.pdf"
    target.write_bytes(_minimal_pdf_bytes("Synthetic PDF Report"))
    res = extract_document_summary(target)
    assert res.extraction_status == "extracted"
    assert res.metadata["page_count"] == 1
    assert "Synthetic PDF Report" in (res.redacted_excerpt or "")


def test_unsupported_and_empty_files(tmp_path: Path) -> None:
    binary = tmp_path / "blob.bin"
    binary.write_bytes(b"\x00\x01\x02")
    assert extract_document_summary(binary).extraction_status == "unsupported_extension"

    empty = tmp_path / "empty.txt"
    empty.write_text("   \n", encoding="utf-8")
    assert extract_document_summary(empty).extraction_status == "empty"


def test_wait_for_file_ready_waits_for_delayed_write(tmp_path: Path) -> None:
    target = tmp_path / "delayed.txt"

    def writer() -> None:
        with target.open("w", encoding="utf-8") as handle:
            handle.write("chunk-1 ")
            handle.flush()
            time.sleep(0.18)
            handle.write("chunk-2")
            handle.flush()

    thread = threading.Thread(target=writer)
    thread.start()
    try:
        ready = wait_for_file_ready(target, timeout_seconds=3.0, poll_interval=0.12)
        assert ready is True
        assert target.read_text(encoding="utf-8") == "chunk-1 chunk-2"
    finally:
        thread.join(timeout=3.0)


def test_redact_preview_caps_length() -> None:
    preview = redact_preview("word " * 100, max_chars=80)
    assert preview is not None
    assert len(preview) <= 80
