"""Controlled local folder quarantine and restore helpers (non-kernel)."""

from datetime import datetime, timezone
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
