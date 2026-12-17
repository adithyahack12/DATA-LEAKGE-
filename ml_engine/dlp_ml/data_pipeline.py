"""Reproducible Phase 1/2 feature dataset builder and EDA summary generator."""

import csv
import json
from pathlib import Path
from typing import Any

import numpy as np

from dlp_ml.content_model import generate_synthetic_content_dataset
from dlp_ml.pii_detector import PiiDetector, make_synthetic_aadhaar

DEFAULT_ARTIFACTS_DIR = Path(__file__).resolve().parents[1] / "artifacts"

FEATURE_CSV_COLUMNS = [
    "sample_id",
    "scenario_category",
    "event_type",
    "source_channel",
    "hour_of_day",
    "is_off_hours",
    "is_usb_channel",
    "file_size_bytes",
    "word_count",
    "pii_entity_count",
    "pii_score",
    "has_keyword_in_name",
    "text",
    "label",
]


def _render_eda_svg(summary: dict[str, Any], output_path: Path) -> None:
    """Render a clean SVG EDA summary chart (class balance and channel split)."""
    total = max(1, int(summary["total_rows"]))
    pos = int(summary["leakage_positive_count"])
    neg = int(summary["normal_negative_count"])
    usb_pos = int(summary["usb_leakage_count"])
    usb_neg = int(summary["usb_normal_count"])

    bars = [
        ("Leakage / Threat (label=1)", pos, "#ef4444"),
        ("Normal Activity (label=0)", neg, "#10b981"),
        ("USB Threat Events", usb_pos, "#f97316"),
        ("USB Normal Events", usb_neg, "#06b6d4"),
    ]
    max_val = max(1, max(v for _, v, _ in bars))

    lines = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="680" height="260" viewBox="0 0 680 260">',
        '<rect width="680" height="260" fill="#0f172a" rx="10"/>',
        '<text x="24" y="34" fill="#f8fafc" font-family="Segoe UI, Arial" font-size="16" font-weight="bold">',
        f'AI-DLP Synthetic Feature Dataset EDA (N={total})</text>',
    ]
    y = 66
    for label, count, color in bars:
        width = int((count / max_val) * 320)
        pct = round((count / total) * 100.0, 1)
        lines.append(
            f'<text x="24" y="{y + 18}" fill="#cbd5e1" font-family="Segoe UI, Arial" font-size="13">{label}</text>'
        )
        lines.append(
            f'<rect x="240" y="{y + 4}" width="{max(4, width)}" height="20" fill="{color}" rx="4"/>'
        )
        lines.append(
            f'<text x="{250 + max(4, width)}" y="{y + 18}" fill="#f8fafc" font-family="Segoe UI, Arial" font-size="12">{count} ({pct}%)</text>'
        )
        y += 44
    lines.append("</svg>")
    output_path.write_text("\n".join(lines), encoding="utf-8")


def build_feature_dataset(
    output_dir: Path = DEFAULT_ARTIFACTS_DIR,
    seed: int = 42,
) -> dict[str, Any]:
    """Generate reproducible feature CSV, EDA JSON summary, and SVG chart from one script."""
    output_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)
    detector = PiiDetector()

    texts, text_labels = generate_synthetic_content_dataset()
    aadhaar_extra = make_synthetic_aadhaar("56789012345")

    rows: list[dict[str, Any]] = []
    sample_idx = 0

    for text, base_label in zip(texts, text_labels):
        sample_idx += 1
        pii_res = detector.analyze(text)
        word_count = len(text.split())

        if base_label == 1:
            is_usb = int(rng.choice([0, 1], p=[0.3, 0.7]))
            hour = int(rng.choice([1, 2, 14, 22, 23]))
            size_bytes = int(rng.integers(12_000, 950_000))
            has_kw = int(rng.choice([0, 1], p=[0.35, 0.65]))
            category = "usb_pii_exfil" if is_usb else "confidential_doc"
            event_type = "usb_file_created" if is_usb else "file_created"
            source_channel = "usb_drive" if is_usb else "demo_folder"
        else:
            is_usb = int(rng.choice([0, 1], p=[0.85, 0.15]))
            hour = int(rng.integers(9, 19))
            size_bytes = int(rng.integers(256, 28_000))
            has_kw = 0
            category = "usb_benign" if is_usb else "normal_demo"
            event_type = "usb_file_created" if is_usb else "file_created"
            source_channel = "usb_drive" if is_usb else "demo_folder"

        rows.append(
            {
                "sample_id": sample_idx,
                "scenario_category": category,
                "event_type": event_type,
                "source_channel": source_channel,
                "hour_of_day": hour,
                "is_off_hours": 1 if (hour < 7 or hour >= 20) else 0,
                "is_usb_channel": is_usb,
                "file_size_bytes": size_bytes,
                "word_count": word_count,
                "pii_entity_count": pii_res.total_entities,
                "pii_score": pii_res.pii_score,
                "has_keyword_in_name": has_kw,
                "text": text,
                "label": base_label,
            }
        )

    # Add realistic edge-case scenarios (e.g., normal-looking filename with hidden PII on USB,
    # and harmless file with "confidential" in name but zero sensitive content).
    edge_cases = [
        (
            f"backup notes copy updated Aadhaar {aadhaar_extra} PAN ABCPK4321M",
            1,
            "usb_disguised_pii",
            "usb_file_created",
            "usb_drive",
            23,
            1,
            48_000,
            0,
        ),
        (
            "Public college brochure for cybersecurity awareness workshop and poster agenda",
            0,
            "benign_false_keyword",
            "file_created",
            "demo_folder",
            11,
            0,
            2_400,
            1,
        ),
    ]
    for idx in range(12):
        text, label, cat, ev_t, chan, hr, usb_flag, sz, kw = edge_cases[idx % len(edge_cases)]
        sample_idx += 1
        pii_res = detector.analyze(text)
        rows.append(
            {
                "sample_id": sample_idx,
                "scenario_category": cat,
                "event_type": ev_t,
                "source_channel": chan,
                "hour_of_day": hr,
                "is_off_hours": 1 if (hr < 7 or hr >= 20) else 0,
                "is_usb_channel": usb_flag,
                "file_size_bytes": sz + idx * 120,
                "word_count": len(text.split()),
                "pii_entity_count": pii_res.total_entities,
                "pii_score": pii_res.pii_score,
                "has_keyword_in_name": kw,
                "text": text,
                "label": label,
            }
        )

    csv_path = output_dir / "features_dataset.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FEATURE_CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    pos_rows = [r for r in rows if r["label"] == 1]
    neg_rows = [r for r in rows if r["label"] == 0]
    summary = {
        "feature_csv": str(csv_path),
        "total_rows": len(rows),
        "leakage_positive_count": len(pos_rows),
        "normal_negative_count": len(neg_rows),
        "usb_leakage_count": sum(1 for r in pos_rows if r["is_usb_channel"] == 1),
        "usb_normal_count": sum(1 for r in neg_rows if r["is_usb_channel"] == 1),
        "mean_pii_positive": round(
            float(np.mean([r["pii_entity_count"] for r in pos_rows])), 3
        ),
        "mean_pii_negative": round(
            float(np.mean([r["pii_entity_count"] for r in neg_rows])), 3
        ),
    }

    (output_dir / "eda_summary.json").write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )
    _render_eda_svg(summary, output_dir / "eda_distribution.svg")
    return summary


if __name__ == "__main__":
    print(json.dumps(build_feature_dataset(), indent=2))
