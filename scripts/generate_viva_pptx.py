"""Generate widescreen dark-navy SentinelDLP Viva Presentation (.pptx)."""

import json
from pathlib import Path
from typing import Any

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

ROOT_DIR = Path(__file__).resolve().parents[1]
EVAL_REPORT_PATH = ROOT_DIR / "ml_engine" / "artifacts" / "evaluation_report.json"
OUT_PPTX_PATH = ROOT_DIR / "docs" / "Viva_Presentation_Slides.pptx"

BG_DARK = RGBColor(0x0B, 0x11, 0x20)
CARD_BG = RGBColor(0x13, 0x1C, 0x31)
CARD_ALT = RGBColor(0x1B, 0x29, 0x45)
ACCENT_CYAN = RGBColor(0x38, 0xBD, 0xF8)
ACCENT_RED = RGBColor(0xEF, 0x44, 0x44)
ACCENT_GREEN = RGBColor(0x10, 0xB9, 0x81)
ACCENT_AMBER = RGBColor(0xF5, 0x9E, 0x0B)
ACCENT_PURPLE = RGBColor(0x8B, 0x5C, 0xF6)
TEXT_LIGHT = RGBColor(0xF8, 0xFA, 0xFC)
TEXT_MUTED = RGBColor(0x94, 0xA3, 0xB8)


def _style_slide_bg(slide: Any) -> None:
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = BG_DARK


def _add_header(slide: Any, title: str, subtitle: str, slide_num: int, total: int) -> None:
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.12))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT_CYAN
    bar.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(0.65), Inches(0.28), Inches(10.5), Inches(0.55))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = title
    p.font.size = Pt(26)
    p.font.bold = True
    p.font.color.rgb = TEXT_LIGHT

    sb = slide.shapes.add_textbox(Inches(0.65), Inches(0.82), Inches(11.5), Inches(0.35))
    stf = sb.text_frame
    sp = stf.paragraphs[0]
    sp.text = subtitle
    sp.font.size = Pt(13)
    sp.font.color.rgb = ACCENT_CYAN

    ft = slide.shapes.add_textbox(Inches(0.65), Inches(7.05), Inches(12.0), Inches(0.3))
    fp = ft.text_frame.paragraphs[0]
    fp.text = f"SentinelDLP  |  B.Tech Major Project Viva  |  Slide {slide_num} / {total}"
    fp.font.size = Pt(10)
    fp.font.color.rgb = TEXT_MUTED
    fp.alignment = PP_ALIGN.RIGHT


def _add_card(
    slide: Any,
    left: float,
    top: float,
    width: float,
    height: float,
    heading: str,
    bullets: list[str],
    accent: RGBColor = ACCENT_CYAN,
    bg_color: RGBColor = CARD_BG,
) -> None:
    shape = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height)
    )
    shape.fill.solid()
    shape.fill.fore_color.rgb = bg_color
    shape.line.color.rgb = CARD_ALT
    shape.line.width = Pt(1.2)

    accent_strip = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(left + 0.14), Inches(top + 0.16), Inches(0.08), Inches(0.34)
    )
    accent_strip.fill.solid()
    accent_strip.fill.fore_color.rgb = accent
    accent_strip.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(left + 0.3), Inches(top + 0.14), Inches(width - 0.45), Inches(height - 0.25))
    tf = tb.text_frame
    tf.word_wrap = True
    p0 = tf.paragraphs[0]
    p0.text = heading
    p0.font.size = Pt(16)
    p0.font.bold = True
    p0.font.color.rgb = TEXT_LIGHT
    p0.space_after = Pt(8)

    for bullet in bullets:
        p = tf.add_paragraph()
        p.text = f"•  {bullet}"
        p.font.size = Pt(13)
        p.font.color.rgb = TEXT_MUTED
        p.space_after = Pt(6)


def _add_table(
    slide: Any,
    left: float,
    top: float,
    width: float,
    height: float,
    headers: list[str],
    rows: list[list[str]],
    highlight_last: bool = False,
) -> None:
    tbl_shape = slide.shapes.add_table(
        len(rows) + 1, len(headers), Inches(left), Inches(top), Inches(width), Inches(height)
    )
    table = tbl_shape.table
    for c_idx, h in enumerate(headers):
        cell = table.cell(0, c_idx)
        cell.fill.solid()
        cell.fill.fore_color.rgb = CARD_ALT
        p = cell.text_frame.paragraphs[0]
        p.text = h
        p.font.size = Pt(12)
        p.font.bold = True
        p.font.color.rgb = ACCENT_CYAN

    for r_idx, row in enumerate(rows):
        is_last = highlight_last and (r_idx == len(rows) - 1)
        for c_idx, val in enumerate(row):
            cell = table.cell(r_idx + 1, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = CARD_ALT if is_last else CARD_BG
            p = cell.text_frame.paragraphs[0]
            p.text = val
            p.font.size = Pt(12)
            p.font.bold = is_last
            p.font.color.rgb = ACCENT_GREEN if is_last else TEXT_LIGHT


def build_deck() -> Path:
    eval_data = json.loads(EVAL_REPORT_PATH.read_text(encoding="utf-8"))
    ablation = eval_data["ablation_table"]

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]
    total_slides = 14

    # Slide 1: Title
    s1 = prs.slides.add_slide(blank)
    _style_slide_bg(s1)
    top_bar = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.18))
    top_bar.fill.solid()
    top_bar.fill.fore_color.rgb = ACCENT_CYAN
    top_bar.line.fill.background()

    badge = s1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.9), Inches(1.2), Inches(3.2), Inches(0.45))
    badge.fill.solid()
    badge.fill.fore_color.rgb = CARD_ALT
    badge.line.color.rgb = ACCENT_CYAN
    bp = badge.text_frame.paragraphs[0]
    bp.text = "SENTINELDLP  •  B.TECH MAJOR PROJECT"
    bp.font.size = Pt(12)
    bp.font.bold = True
    bp.font.color.rgb = ACCENT_CYAN
    bp.alignment = PP_ALIGN.CENTER

    title_box = s1.shapes.add_textbox(Inches(0.9), Inches(1.95), Inches(11.5), Inches(2.1))
    ttf = title_box.text_frame
    ttf.word_wrap = True
    tp = ttf.paragraphs[0]
    tp.text = "AI-Driven Intelligent Data Leakage Prevention & Risk Assessment System"
    tp.font.size = Pt(38)
    tp.font.bold = True
    tp.font.color.rgb = TEXT_LIGHT

    sub_p = ttf.add_paragraph()
    sub_p.text = "With Real-Time Mobile Threat Alerts, Endpoint Monitoring & Controlled Quarantine"
    sub_p.font.size = Pt(20)
    sub_p.font.color.rgb = ACCENT_CYAN
    sub_p.space_before = Pt(12)

    _add_card(
        s1, 0.9, 4.5, 5.5, 1.8,
        "Project Stack",
        [
            "Windows Agent: Watchdog + USB + Clipboard + Network + App Monitor",
            "ML Engine: Presidio (Verhoeff Aadhaar/PAN/IFSC) + TF-IDF+LR + Isolation Forest",
            "Backend & Console: FastAPI + SQLite + JWT + FCM + Flutter + Web Dashboard",
        ],
        ACCENT_GREEN,
    )
    _add_card(
        s1, 6.7, 4.5, 5.7, 1.8,
        "Repository & Team",
        [
            "Department of Computer Science & Engineering (2026)",
            "GitHub: https://github.com/adithyahack12/DATA-LEAKGE-",
            "Automated Verification: 40 Python tests + 5 Flutter tests passing",
        ],
        ACCENT_PURPLE,
    )

    # Slide 2: Problem Statement
    s2 = prs.slides.add_slide(blank)
    _style_slide_bg(s2)
    _add_header(s2, "Problem Statement & Motivation", "Why legacy rule-only DLP falls short in modern endpoints", 2, total_slides)
    _add_card(
        s2, 0.65, 1.45, 5.8, 5.2,
        "Limitations of Traditional DLP",
        [
            "Rigid regex rules trigger false positives on random 12-digit IDs.",
            "Single-channel monitors miss coordinated USB copies, clipboard copies, or archive tools.",
            "Raw sensitive documents sent to central servers create secondary leakage risk.",
            "Security teams lack instant mobile triage and explainable 0-100 risk attribution.",
        ],
        ACCENT_RED,
    )
    _add_card(
        s2, 6.8, 1.45, 5.85, 5.2,
        "Our Solution: SentinelDLP",
        [
            "On-device text extraction (.txt, .pdf, .docx, .csv) & PII masking before upload.",
            "Multi-channel endpoint sensors: Protected folders, USB drives, Clipboard, Transfer apps, Network egress.",
            "Weighted AI Risk Fusion (PII 45% + Content ML 30% + Behavior Anomaly 25%).",
            "DB-first SQLite commit before FCM mobile push + Desktop dashboard & controlled quarantine.",
        ],
        ACCENT_GREEN,
    )

    # Slide 3: Objectives
    s3 = prs.slides.add_slide(blank)
    _style_slide_bg(s3)
    _add_header(s3, "Core Project Objectives", "End-to-end engineering goals from endpoint to mobile triage", 3, total_slides)
    _add_card(s3, 0.65, 1.45, 3.85, 2.5, "1. Endpoint Visibility", ["Monitor protected directories for created/modified/moved events.", "Wait for write stabilization before reading or hashing files."], ACCENT_CYAN)
    _add_card(s3, 4.72, 1.45, 3.85, 2.5, "2. Multi-Vector Exfil", ["Monitor removable USB drive file writes (DRIVE_REMOVABLE).", "Scan clipboard PII copies, transfer apps, and outbound sockets."], ACCENT_AMBER)
    _add_card(s3, 8.80, 1.45, 3.85, 2.5, "3. Privacy-First PII", ["Detect Aadhaar (Verhoeff), PAN, IFSC, Email, Credit Card locally.", "Mask raw PII on endpoint before HTTP telemetry leaves device."], ACCENT_RED)
    _add_card(s3, 0.65, 4.2, 5.85, 2.45, "4. Explainable AI Fusion", ["Fuse Presidio PII, TF-IDF + Logistic Regression, and Isolation Forest.", "Freeze training-time Isolation Forest calibration bounds to avoid batch drift."], ACCENT_PURPLE)
    _add_card(s3, 6.80, 4.2, 5.85, 2.45, "5. Real-Time Alerting & Response", ["Commit SQLite alert first so push carries real DB alert_id.", "Operate via 5-screen Flutter app & HTML5 web dashboard with quarantine/restore."], ACCENT_GREEN)

    # Slide 4: Architecture
    s4 = prs.slides.add_slide(blank)
    _style_slide_bg(s4)
    _add_header(s4, "End-to-End System Architecture", "Modular pipeline connecting Windows endpoint sensors to mobile & web consoles", 4, total_slides)
    _add_card(
        s4, 0.65, 1.5, 3.7, 4.9,
        "Windows Endpoint Agent",
        [
            "ProtectedFoldersWatcher (Watchdog)",
            "UsbDriveMonitor (GetDriveTypeW)",
            "ClipboardMonitor (CF_UNICODETEXT)",
            "ApplicationMonitor (Toolhelp32)",
            "NetworkEgressMonitor (psutil)",
            "Local Extractor + Presidio + TF-IDF",
        ],
        ACCENT_CYAN,
    )
    _add_card(
        s4, 4.75, 1.5, 3.8, 4.9,
        "FastAPI + ML Risk Backend",
        [
            "X-API-Key & HS256 JWT Auth",
            "Authorized Devices Registry & Revocation",
            "Isolation Forest + 0-100 Risk Fusion",
            "SQLite WAL (events, alerts, audit_logs)",
            "Controlled Folder Quarantine & Restore",
            "DB-First FCM Notification Dispatcher",
        ],
        ACCENT_PURPLE,
    )
    _add_card(
        s4, 8.95, 1.5, 3.7, 4.9,
        "Analyst Consoles",
        [
            "Instant HTML5 Web Dashboard (/dashboard)",
            "5-Screen Flutter Android/Web App",
            "Live KPIs, 7-Day Trend, Top Risky Users",
            "Explainable Score Gauge & Masked PII",
            "Acknowledge / Escalate / Quarantine Actions",
            "Immutable Audit Trail Inspection",
        ],
        ACCENT_GREEN,
    )

    # Slide 5: Blueprint Corrections
    s5 = prs.slides.add_slide(blank)
    _style_slide_bg(s5)
    _add_header(s5, "Key Technical Corrections Implemented", "Resolving real-world security & ML flaws from the initial blueprint", 5, total_slides)
    _add_table(
        s5, 0.65, 1.45, 12.0, 5.2,
        ["Component", "Initial Blueprint Flaw", "Implemented Engineering Fix"],
        [
            ["Aadhaar Detection", "Plain 12-digit regex matches random numbers", "Official Verhoeff checksum + UIDAI context scoring"],
            ["USB Monitoring", "Mount notification misses file copy events", "Attach live Watchdog observer to removable drive roots"],
            ["File Watcher", "Reads partial/locked files mid-copy", "Poll st_size & st_mtime_ns until file write stabilizes"],
            ["Isolation Forest", "Per-batch percentile drift breaks scores", "Freeze calibration bounds (calib_low/high) from training"],
            ["Push Ordering", "FCM sent before DB write / placeholder ID", "Commit SQLite first; pass persisted integer alert_id"],
            ["GRU Reference", "Trailing Sigmoid paired with BCEWithLogitsLoss", "Return raw logits in BehaviorSequenceGRU forward()"],
            ["Enforcement Claim", "User-mode watcher claimed to block OS writes", "Honest controlled folder quarantine + simulated_quarantine"],
        ],
    )

    # Slide 6: Endpoint Agent Sensors
    s6 = prs.slides.add_slide(blank)
    _style_slide_bg(s6)
    _add_header(s6, "Windows Endpoint Protection Agent (agent/)", "Five user-mode sensors protecting authorized devices", 6, total_slides)
    _add_card(s6, 0.65, 1.45, 5.8, 2.5, "Folder & Write-Stabilization Watcher", ["Rejects drive roots (C:\\) and Windows system folders.", "Extracts .txt, .csv, .pdf, .docx locally with UTF-8 BOM handling."], ACCENT_CYAN)
    _add_card(s6, 6.85, 1.45, 5.8, 2.5, "Removable USB Drive Monitor", ["Polls GetDriveTypeW == DRIVE_REMOVABLE dynamically.", "Attaches Watchdog directly to mounted USB drive letters."], ACCENT_AMBER)
    _add_card(s6, 0.65, 4.2, 3.8, 2.5, "Clipboard PII Sensor", ["Reads CF_UNICODETEXT via Win32 ctypes.", "SHA-256 deduplicated; masks raw PII locally."], ACCENT_RED)
    _add_card(s6, 4.75, 4.2, 3.8, 2.5, "Transfer App Monitor", ["Detects filezilla.exe, winscp.exe, rclone.exe, 7z.exe, winrar.exe.", "Fires app_policy_alert + Windows toast."], ACCENT_PURPLE)
    _add_card(s6, 8.85, 4.2, 3.8, 2.5, "Network Egress Monitor", ["Tracks watched-app sockets & exfil ports via psutil.", "Flags outbound upload byte spikes without DPI."], ACCENT_GREEN)

    # Slide 7: Local PII & Content Classification
    s7 = prs.slides.add_slide(blank)
    _style_slide_bg(s7)
    _add_header(s7, "Local PII Detection & Content Classification", "Zero raw sensitive document upload to the central server", 7, total_slides)
    _add_card(
        s7, 0.65, 1.45, 5.8, 5.1,
        "Microsoft Presidio + Indian PII",
        [
            "Custom AadhaarRecognizer with Verhoeff checksum validation.",
            "Custom PanRecognizer (ABCDE1234F) and IfscRecognizer (SBIN0001234).",
            "Built-in Presidio recognizers: EMAIL_ADDRESS, PHONE_NUMBER, CREDIT_CARD, PERSON.",
            "Endpoint masks matches (XXXX-XXXX-2341, [REDACTED_PAN]) before HTTP POST.",
        ],
        ACCENT_RED,
    )
    _add_card(
        s7, 6.85, 1.45, 5.8, 5.1,
        "TF-IDF + Logistic Regression Classifier",
        [
            "Trained on documented synthetic confidential-vs-normal dataset (108 rows).",
            "1-2 n-gram TF-IDF features paired with L2-regularized Logistic Regression.",
            f"Holdout precision: {ablation['tfidf_lr_only']['precision']:.4f} | recall: {ablation['tfidf_lr_only']['recall']:.4f} | F1: {ablation['tfidf_lr_only']['f1']:.4f}.",
            f"Average inference latency: {ablation['tfidf_lr_only']['avg_latency_ms']:.3f} ms per document.",
        ],
        ACCENT_CYAN,
    )

    # Slide 8: Behavioral Model & Risk Fusion
    s8 = prs.slides.add_slide(blank)
    _style_slide_bg(s8)
    _add_header(s8, "Behavioral Anomaly & 0-100 Risk Fusion", "Combining statistical anomaly detection with policy escalation floors", 8, total_slides)
    _add_card(
        s8, 0.65, 1.45, 5.8, 5.1,
        "Calibrated Isolation Forest",
        [
            "Features: hour_of_day, is_off_hours, is_usb_channel, log(size), log(words), pii_count, content_prob.",
            "StandardScaler + IsolationForest calibrated once on training data.",
            "Frozen calib_low and calib_high bounds prevent score drift at inference.",
            f"Standalone Isolation Forest F1: {ablation['isolation_forest_only']['f1']:.4f} (Recall {ablation['isolation_forest_only']['recall']:.4f}).",
        ],
        ACCENT_PURPLE,
    )
    _add_card(
        s8, 6.85, 1.45, 5.8, 5.1,
        "Weighted Risk Fusion & Policy Floors",
        [
            "Formula: 0.45 * PII + 0.30 * Content + 0.25 * BehaviorAnomaly (0-100).",
            "USB File Write + High-Risk PII -> minimum 85 (Critical).",
            "Clipboard High-Risk PII Copy -> minimum 75 (High).",
            "Outbound Network Transfer / Flagged App -> minimum 70 (High).",
            "Severity tiers: <30 Low, 30-59 Medium, 60-79 High, >=80 Critical.",
        ],
        ACCENT_AMBER,
    )

    # Slide 9: Backend, Auth & Controlled Quarantine
    s9 = prs.slides.add_slide(blank)
    _style_slide_bg(s9)
    _add_header(s9, "FastAPI Backend, Auth & Controlled Quarantine", "Secure persistence, authorization enforcement, and reversible quarantine", 9, total_slides)
    _add_card(
        s9, 0.65, 1.45, 5.8, 5.1,
        "API, Database & Notifications",
        [
            "SQLite WAL mode: endpoint_events, alerts, audit_logs, users, device_tokens, authorized_devices.",
            "Dual Auth: X-API-Key (constant-time compare) for agent; PBKDF2-SHA256 + HS256 JWT for analysts.",
            "Revoked devices automatically escalate incoming telemetry to critical (score >= 92).",
            "DB-first alert commit before FCM push guarantees valid integer alert_id.",
        ],
        ACCENT_CYAN,
    )
    _add_card(
        s9, 6.85, 1.45, 5.8, 5.1,
        "Controlled Folder Quarantine & Restore",
        [
            "quarantine_file safely moves flagged protected_files/ items into quarantine_demo/.",
            "Path-traversal protection rejects files outside configured protected directories.",
            "restore_file returns quarantined file to its original protected location with audit logging.",
            "simulate_block remains clearly labeled as non-kernel demo response.",
        ],
        ACCENT_GREEN,
    )

    # Slide 10: Desktop & Mobile Consoles
    s10 = prs.slides.add_slide(blank)
    _style_slide_bg(s10)
    _add_header(s10, "Analyst Consoles: Web Dashboard & Flutter App", "Instant browser access plus 5-screen mobile management", 10, total_slides)
    _add_card(
        s10, 0.65, 1.45, 5.8, 5.1,
        "Instant HTML5 Dashboard (/dashboard)",
        [
            "36 KB single-file dark-navy console served directly by FastAPI with GZip.",
            "KPI cards: Total Events, Open Alerts, Quarantined/Blocked, MTTR.",
            "7-Day Risk Trend SVG chart + Top Risky Users + Recent Alerts table.",
            "Alert modal with radial gauge, breakdown bars, masked preview, Quarantine/Restore.",
        ],
        ACCENT_CYAN,
    )
    _add_card(
        s10, 6.85, 1.45, 5.8, 5.1,
        "5-Screen Flutter Mobile App (mobile_app/)",
        [
            "1. Login / Registration (JWT secure storage + runtime URL config).",
            "2. Threat Monitor Dashboard (live KPIs, severity chips, auto-polling).",
            "3. Alert Detail Screen (0-100 gauge, masked PII, Acknowledge/Escalate/Block).",
            "4. Endpoint Telemetry Events (filterable by channel).",
            "5. Audit Trail & Settings (immutable compliance log).",
        ],
        ACCENT_PURPLE,
    )

    # Slide 11: Ablation Results
    s11 = prs.slides.add_slide(blank)
    _style_slide_bg(s11)
    _add_header(
        s11,
        "Ablation Study & Quantitative Evaluation",
        f"Evaluated on held-out test split (N={eval_data['test_rows']} of {eval_data['dataset_rows_total']} scenarios)",
        11,
        total_slides,
    )
    model_labels = [
        ("keyword_baseline", "Keyword Baseline"),
        ("presidio_pii_only", "Presidio PII Only"),
        ("isolation_forest_only", "Isolation Forest Only"),
        ("tfidf_lr_only", "TF-IDF + Logistic Regression"),
        ("hist_gradient_boosting", "HistGradientBoosting"),
        ("full_risk_fusion_engine", "Full Risk Fusion Engine"),
    ]
    rows = []
    for key, label in model_labels:
        m = ablation[key]
        rows.append([
            label,
            f"{m['pr_auc']:.4f}",
            f"{m['roc_auc']:.4f}",
            f"{m['precision']:.4f}",
            f"{m['recall']:.4f}",
            f"{m['f1']:.4f}",
            f"{m['avg_latency_ms']:.3f} ms",
        ])
    _add_table(
        s11, 0.65, 1.5, 12.0, 4.9,
        ["Model / Stage", "PR-AUC", "ROC-AUC", "Precision", "Recall", "F1-Score", "Avg Latency"],
        rows,
        highlight_last=True,
    )

    # Slide 12: Explainability & Live E2E Metrics
    s12 = prs.slides.add_slide(blank)
    _style_slide_bg(s12)
    _add_header(s12, "Explainability (SHAP-Style) & Live E2E Latency", "Transparent alert attribution meeting the < 5 second SLA", 12, total_slides)
    ex = eval_data["shap_examples"][1]
    contrib = ex["explanation"]["additive_contributions"]
    _add_card(
        s12, 0.65, 1.45, 5.8, 5.1,
        f"Sample #{ex['sample_id']} Attribution (Score {ex['fused_risk_score']} - {ex['severity'].upper()})",
        [
            f"Expected baseline score: {ex['explanation']['expected_baseline_score']}",
            f"PII contribution: +{contrib['pii_contribution']}",
            f"Content contribution: +{contrib['content_contribution']}",
            f"Behavior contribution: +{contrib['behavior_contribution']}",
            "Top tokens: " + ", ".join(ex["explanation"]["top_positive_tokens"]),
        ],
        ACCENT_AMBER,
    )
    _add_card(
        s12, 6.85, 1.45, 5.8, 5.1,
        "Measured Live End-to-End Verification",
        [
            "verify_live.py live file -> agent -> FastAPI -> SQLite -> alert pipeline:",
            "Detected & scored in ~1.51 seconds (well under 5.0 s SLA).",
            "Generated high/critical alert with masked PAN/Aadhaar/Email.",
            "Recorded quarantine status & immutable audit trail in SQLite.",
        ],
        ACCENT_GREEN,
    )

    # Slide 13: Security Hardening & Automated Testing
    s13 = prs.slides.add_slide(blank)
    _style_slide_bg(s13)
    _add_header(s13, "Security Hardening & Automated Test Coverage", "Verified defenses against common API & data-leakage vulnerabilities", 13, total_slides)
    _add_card(
        s13, 0.65, 1.45, 5.8, 5.1,
        "Security Controls Verified",
        [
            "JWT tampering protection (rejects alg=none and expired tokens).",
            "Parameterized SQLite queries block SQL injection in alert/event filters.",
            "Strict CORS allowlist for local web console without wildcard secrets.",
            "Quarantine path-traversal guard rejects files outside protected_files/.",
            "Zero raw Aadhaar/PAN persisted in backend excerpt or evidence.",
        ],
        ACCENT_RED,
    )
    _add_card(
        s13, 6.85, 1.45, 5.8, 5.1,
        "Automated Test & Runner Suite",
        [
            "40 Python tests (pytest): API, ML, Clipboard, Network, Quarantine, USB, Security.",
            "5 Flutter widget & model tests + flutter analyze (0 issues).",
            "Pure cmd.exe runner (run.bat): run, run test, run verify, run android, run stop.",
            "Open-source MIT LICENSE + full thesis DOCX & Markdown documentation.",
        ],
        ACCENT_CYAN,
    )

    # Slide 14: Limitations & Future Scope
    s14 = prs.slides.add_slide(blank)
    _style_slide_bg(s14)
    _add_header(s14, "Limitations, Future Scope & Conclusion", "Honest security boundaries and roadmap for enterprise scale", 14, total_slides)
    _add_card(
        s14, 0.65, 1.45, 5.8, 5.1,
        "Documented Scope Boundaries",
        [
            "User-mode Watchdog/psutil provides detection and controlled folder quarantine.",
            "Cannot intercept kernel-level raw I/O or TLS-encrypted payloads without drivers/proxy.",
            "simulate_block is explicitly labeled as non-kernel enforcement.",
        ],
        ACCENT_AMBER,
    )
    _add_card(
        s14, 6.85, 1.45, 5.8, 5.1,
        "Future Work & Conclusion",
        [
            "Windows Filesystem Minifilter Driver (FltRegisterFilter) for kernel I/O blocking.",
            "Production fine-tuning of BehaviorSequenceGRU & DistilBERT on enterprise logs.",
            "Conclusion: Delivered a privacy-first, explainable, multi-channel DLP system under 2s latency.",
        ],
        ACCENT_GREEN,
    )

    OUT_PPTX_PATH.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUT_PPTX_PATH))
    return OUT_PPTX_PATH


if __name__ == "__main__":
    out = build_deck()
    print(f"GENERATED_PPTX={out}")
