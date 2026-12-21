"""Controlled local folder quarantine and restore helpers (non-kernel)."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import shutil
from typing import Any


def _is_within_any(candidate: Path, allowed_roots: list[Path]) -> bool:
    resolved_candidate = candidate.resolve()
    return any(resolved_candidate.is_relative_to(root.resolve()) for root in allowed_roots)


def quarantine_protected_file(
    *,
    source_path: str | Path,
    quarantine_dir: Path,
    allowed_dirs: list[Path],
    alert_id: int,
) -> dict[str, Any]:
    """Move a flagged file from a protected folder into the isolated quarantine folder."""
    source = Path(source_path).expanduser().resolve()
    if not _is_within_any(source, allowed_dirs):
        raise ValueError(
            "Controlled quarantine is restricted to files inside configured protected folders."
        )
    if not source.exists() or not source.is_file():
        raise FileNotFoundError(f"Protected file is no longer present at '{source}'.")

    q_root = quarantine_dir.expanduser().resolve()
    q_root.mkdir(parents=True, exist_ok=True)

    candidate = q_root / f"alert_{alert_id}_{source.name}"
    counter = 1
    while candidate.exists():
        candidate = q_root / f"alert_{alert_id}_{counter}_{source.name}"
        counter += 1

    shutil.move(str(source), str(candidate))
    return {
        "original_path": str(source),
        "quarantined_path": str(candidate),
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
        "active": True,
    }


def restore_quarantined_file(
    *,
    quarantined_path: str | Path,
    original_path: str | Path,
    quarantine_dir: Path,
    allowed_dirs: list[Path],
) -> dict[str, Any]:
    """Restore a previously quarantined file back to its validated protected folder path."""
    q_file = Path(quarantined_path).expanduser().resolve()
    orig_file = Path(original_path).expanduser().resolve()
    q_root = quarantine_dir.expanduser().resolve()

    if not q_file.is_relative_to(q_root):
        raise ValueError("Refusing to restore a file outside the configured quarantine directory.")
    if not _is_within_any(orig_file, allowed_dirs):
        raise ValueError("Refusing to restore outside configured protected directories.")
    if not q_file.exists() or not q_file.is_file():
        raise FileNotFoundError(f"Quarantined file not found at '{q_file}'.")

    orig_file.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(q_file), str(orig_file))
    return {
        "original_path": str(orig_file),
        "quarantined_path": str(q_file),
        "restored_at": datetime.now(timezone.utc).isoformat(),
        "active": False,
    }


def _resolve_vault_file(file_name: str, quarantine_dir: Path) -> Path:
    clean_name = Path(file_name).name
    if not clean_name or clean_name != file_name or clean_name in (".", "..", ".gitkeep"):
        raise ValueError("Invalid quarantined file name.")
    q_root = quarantine_dir.expanduser().resolve()
    candidate = (q_root / clean_name).resolve()
    if not candidate.is_relative_to(q_root) or not candidate.exists() or not candidate.is_file():
        raise FileNotFoundError(f"Quarantined file '{clean_name}' not found.")
    return candidate


def list_quarantined_files(quarantine_dir: Path) -> list[dict[str, Any]]:
    """List all isolated files currently stored in the controlled quarantine directory."""
    q_root = quarantine_dir.expanduser().resolve()
    if not q_root.exists():
        return []
    items: list[dict[str, Any]] = []
    for entry in sorted(q_root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not entry.is_file() or entry.name.startswith("."):
            continue
        stat = entry.stat()
        digest = hashlib.sha256()
        with entry.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        items.append(
            {
                "file_name": entry.name,
                "quarantined_path": str(entry.resolve()),
                "file_size_bytes": int(stat.st_size),
                "sha256": digest.hexdigest(),
                "quarantined_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            }
        )
    return items


def delete_quarantined_file(*, file_name: str, quarantine_dir: Path) -> dict[str, Any]:
    """Permanently delete a quarantined file after strict path validation."""
    target = _resolve_vault_file(file_name, quarantine_dir)
    target.unlink()
    return {
        "file_name": file_name,
        "action": "deleted",
        "message": f"Permanently deleted quarantined file '{file_name}'.",
    }
