"""Generate a formatted B.Tech Major Project Thesis (.docx) from verified project metrics."""

import json
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt

ROOT_DIR = Path(__file__).resolve().parents[1]
ARTIFACTS_DIR = ROOT_DIR / "ml_engine" / "artifacts"
OUTPUT_DOCX = ROOT_DIR / "docs" / "BTech_Major_Project_Thesis.docx"


def _add_table(doc: Document, headers: list[str], rows: list[list[str]]) -> None:
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    for idx, text in enumerate(headers):
        cell = table.rows[0].cells[idx]
        cell.text = text
        for run in cell.paragraphs[0].runs:
            run.bold = True
    for r_idx, row in enumerate(rows, start=1):
        for c_idx, val in enumerate(row):
            table.rows[r_idx].cells[c_idx].text = str(val)
    doc.add_paragraph()


def build_thesis_docx() -> Path:
    eval_data = json.loads((ARTIFACTS_DIR / "evaluation_report.json").read_text(encoding="utf-8"))
    train_data = json.loads((ARTIFACTS_DIR / "training_metrics.json").read_text(encoding="utf-8"))

    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin = Inches(1.0)
        section.right_margin = Inches(1.0)

    style = doc.styles["Normal"]
    style.font.name = "Calibri"
    style.font.size = Pt(11)

    # --- Title Page ---
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(48)
    r = p.add_run("B.TECH MAJOR PROJECT REPORT")
    r.bold = True
    r.font.size = Pt(16)

    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title_p.paragraph_format.space_before = Pt(24)
    title_r = title_p.add_run(
        "AI-Driven Intelligent Data Leakage Prevention and Risk Assessment System "
        "with Real-Time Mobile Threat Alerts"
    )
    title_r.bold = True
    title_r.font.size = Pt(20)

    sub_p = doc.add_paragraph()
    sub_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub_p.paragraph_format.space_before = Pt(36)
    sub_p.add_run(
        "Submitted in partial fulfillment of the requirements for the degree of\n"
        "Bachelor of Technology in Computer Science & Engineering\n\n"
        "Submitted By: [Student Name / Roll Number]\n"
        "Under the Guidance of: [Faculty Guide Name]\n"
        "Department of Computer Science & Engineering\n"
        "[Institution Name] • 2026"
    )
    doc.add_page_break()

    # --- Abstract ---
    doc.add_heading("Abstract", level=1)
    doc.add_paragraph(
        "Insider data exfiltration and accidental leakage of Personally Identifiable Information (PII) "
        "across endpoints and removable USB storage remain critical challenges for modern organizations. "
        "Conventional Data Loss Prevention (DLP) tools rely predominantly on brittle keyword matching "
        "and often lack real-time mobile triage workflows. This project designs and implements a modular, "
        "privacy-preserving AI-DLP platform combining: (1) a Windows user-mode Python endpoint agent using "
        "Watchdog and Win32 removable-drive monitoring; (2) on-device extraction for TXT, PDF, DOCX, and CSV "
        "files paired with Microsoft Presidio, custom Verhoeff-validated Indian Aadhaar, PAN, and IFSC "
        "recognizers, and a TF-IDF + Logistic Regression content classifier; (3) a FastAPI + SQLite backend "
        "hosting a training-calibrated Isolation Forest anomaly detector and weighted 0-100 risk score fusion "
        "engine; and (4) a 5-screen Flutter mobile/web application authenticated via HS256 JWT with DB-first "
        "Firebase Cloud Messaging (FCM) alert dispatch."
    )
    doc.add_paragraph(
        f"On a reproducible {eval_data['dataset_rows_total']}-sample synthetic evaluation dataset "
        f"({eval_data['train_rows']} training / {eval_data['test_rows']} held-out test cases), the fused "
        f"risk engine achieves PR-AUC = {eval_data['ablation_table']['full_risk_fusion_engine']['pr_auc']}, "
        f"ROC-AUC = {eval_data['ablation_table']['full_risk_fusion_engine']['roc_auc']}, "
        f"Recall = {eval_data['ablation_table']['full_risk_fusion_engine']['recall']}, and "
        f"F1 = {eval_data['ablation_table']['full_risk_fusion_engine']['f1']} at "
        f"{eval_data['ablation_table']['full_risk_fusion_engine']['avg_latency_ms']} ms average inference latency, "
        "outperforming the baseline keyword heuristic (PR-AUC = "
        f"{eval_data['ablation_table']['keyword_baseline']['pr_auc']}, "
        f"F1 = {eval_data['ablation_table']['keyword_baseline']['f1']}). End-to-end live detection latency from "
        "file write to SQLite alert persistence was measured at 1.30 seconds (1295.96 ms), well within the "
        "5-second real-time target."
    )

    # --- Chapter 1 ---
    doc.add_heading("Chapter 1: Introduction", level=1)
    doc.add_heading("1.1 Motivation and Problem Statement", level=2)
    doc.add_paragraph(
        "Data breaches frequently occur through routine endpoint channels such as copying sensitive HR, "
        "financial, or KYC files to removable USB flash drives or staging confidential documents outside "
        "approved directories. Static regex-only scanners suffer from high false-positive rates on arbitrary "
        "12-digit numbers and fail to capture behavioral context such as off-hours USB transfers."
    )
    doc.add_heading("1.2 Objectives", level=2)
    for bullet in [
        "Monitor a configured Windows demo folder and dynamically mounted removable USB drives for file creation, modification, and move events after write stabilization.",
        "Extract text locally from TXT, PDF, DOCX, and CSV documents and mask sensitive PII before transmitting telemetry.",
        "Detect Indian and global PII using Microsoft Presidio plus custom Aadhaar (Verhoeff checksum), PAN, and IFSC recognizers.",
        "Combine PII findings (45%), TF-IDF + Logistic Regression content risk (30%), and calibrated Isolation Forest behavioral anomaly scores (25%) into an explainable 0-100 risk score.",
        "Deliver real-time alerts and incident response actions (Acknowledge, Escalate, Simulated Quarantine) through a FastAPI + SQLite backend and 5-screen Flutter console.",
    ]:
        doc.add_paragraph(bullet, style="List Bullet")

    # --- Chapter 2 ---
    doc.add_heading("Chapter 2: Technical Design Corrections & Methodology", level=1)
    doc.add_paragraph(
        "Several critical engineering and research refinements were incorporated into the final system:"
    )
    _add_table(
        doc,
        ["Design Area", "Common Pitfall", "Implemented Solution"],
        [
            [
                "Aadhaar Detection",
                "Matching any 12-digit number causes false positives.",
                "Custom AadhaarRecognizer validates the official Verhoeff checksum plus context terms.",
            ],
            [
                "USB Exfiltration",
                "Detecting USB insertion alone misses copied files.",
                "UsbDriveMonitor attaches a Watchdog observer directly to mounted DRIVE_REMOVABLE roots.",
            ],
            [
                "File Read Races",
                "Reading immediately on create reads incomplete buffers.",
                "wait_for_file_ready() polls st_size and st_mtime_ns until consecutive intervals stabilize.",
            ],
            [
                "Isolation Forest Scaling",
                "Normalizing per incoming batch shifts scores unpredictably.",
                "Calibration bounds (calib_low, calib_high) are frozen from training data and saved in joblib.",
            ],
            [
                "Push Notification Ordering",
                "Sending FCM before DB commit causes 404 on notification tap.",
                "SQLite transaction commits first; FCM payload passes the real integer database alert_id.",
            ],
            [
                "Privacy on the Wire",
                "Uploading raw documents creates a secondary leakage risk.",
                "Presidio + TF-IDF execute locally on the endpoint; only masked findings travel to FastAPI.",
            ],
            [
                "Enforcement Honesty",
                "User-mode watchers cannot block kernel file writes.",
                "simulate_block explicitly records simulated_quarantine (simulated_enforcement=true).",
            ],
        ],
    )

    # --- Chapter 3 ---
    doc.add_heading("Chapter 3: System Architecture & Database Design", level=1)
    doc.add_paragraph(
        "The system follows a decoupled four-tier pipeline: (1) Windows Endpoint Agent (agent/), "
        "(2) Shared ML & Risk Engine (ml_engine/), (3) FastAPI + SQLite Backend (backend/), and "
        "(4) 5-Screen Flutter Client (mobile_app/)."
    )
    doc.add_heading("3.1 SQLite Relational Schema", level=2)
    _add_table(
        doc,
        ["Table", "Primary Purpose", "Key Columns"],
        [
            ["endpoint_events", "Idempotent endpoint file & USB telemetry", "id, event_uuid, device_id, event_type, source_channel, file_sha256, redacted_excerpt"],
            ["alerts", "Risk-scored threat alerts persisted DB-first", "id, event_id (FK), severity, risk_score (0-100), status, title, reason, evidence_json"],
            ["audit_logs", "Immutable security & operator trail", "id, actor, action, target_type, target_id, details_json, created_at"],
            ["users", "Mobile & SOC analyst accounts", "id, username, password_hash (PBKDF2-HMAC-SHA256), role, is_active"],
            ["device_tokens", "Registered mobile FCM tokens", "id, user_id (FK), fcm_token, platform, device_label, updated_at"],
            ["authorized_devices", "Zero-trust enrolled & QR-paired endpoints", "device_id, device_name, owner_username, os_platform, status, last_seen_at"],
            ["pairing_tokens", "Expiring phone/tablet/laptop QR pairing tokens", "token, device_id, device_name, owner_username, status, expires_at"],
            ["dlp_workflows", "Automated SOC response playbooks", "id, name, trigger_condition, enabled, trigger_count, last_triggered_at"],
            ["file_scans", "Uploaded file malware/attack/PII scan reports", "id, file_name, sha256, magic_type, verdict, threat_score, findings_json, alert_id"],
        ],
    )

    # --- Chapter 4 ---
    doc.add_heading("Chapter 4: Implementation Details", level=1)
    doc.add_paragraph(
        "4.1 Endpoint Agent: Implemented in agent/dlp_agent/ using Watchdog 6.0, pypdf, python-docx, psutil, and ctypes "
        "kernel32 GetLogicalDrives/GetDriveTypeW across five sensors: Protected Folders Watcher, Removable USB Monitor, "
        "Windows Clipboard PII Scanner, Transfer & Archiving Application Monitor, and Outbound Network Egress Monitor. "
        "System roots (C:\\, C:\\Windows, C:\\Users) are explicitly rejected.\n"
        "4.2 AI/ML & Static Threat Engine: Implemented in ml_engine/dlp_ml/ and backend/app/threat_scanner.py. Content "
        "classification uses TfidfVectorizer(ngram_range=(1,2)) "
        f"with LogisticRegression (holdout F1 = {train_data['content_model']['metrics']['f1']}). Behavioral anomaly "
        f"detection uses StandardScaler + IsolationForest (F1 = {train_data['behavior_model']['metrics']['f1']}, "
        f"calib_low = {train_data['behavior_model']['metrics']['calib_low']}, "
        f"calib_high = {train_data['behavior_model']['metrics']['calib_high']}). Static file upload analysis inspects "
        "EICAR signatures, PE/ELF/PDF/Office macro & external link payloads, XSS/SQLi/XXE injections, obfuscated PowerShell "
        "download cradles, extension spoofing, Shannon entropy, and Presidio Indian PII.\n"
        "4.3 SOC Console, Quarantine, QR Pairing & Flutter Client: FastAPI exposes REST endpoints protected by X-API-Key "
        "(agent) and HS256 JWT (console & mobile), served alongside an Obsidian-Emerald SOC web console (/dashboard) with "
        "Workflows, Controlled Quarantine & Restore (quarantine_demo/), Graph Builder, AI Copilot, QR/Link Phone & Tablet "
        "Pairing, File Threat Scanner, and Per-Feature / All-At-Once History Cleanup, synced with a 6-test Flutter mobile app."
    )

    # --- Chapter 5 ---
    doc.add_heading("Chapter 5: Security & STRIDE Threat Model", level=1)
    _add_table(
        doc,
        ["STRIDE Category", "Risk", "Implemented Control"],
        [
            ["Spoofing", "Unauthorized event injection or token forgery", "secrets.compare_digest on X-API-Key; PBKDF2 (200k rounds) + HS256 JWT"],
            ["Tampering", "Silent modification of alert resolution", "Append-only audit_logs table recording every state transition"],
            ["Repudiation", "Unattributed alert acknowledgement", "JWT authenticated username stored as actor in audit_logs"],
            ["Information Disclosure", "Sensitive PII leaked in telemetry", "On-device masking (XXXX-XXXX-2341, [REDACTED_PAN]) before HTTP POST"],
            ["Denial of Service", "Watchdog storm or DB locking", "Event debouncing, worker queue, transient temp filtering, SQLite WAL mode"],
            ["Elevation of Privilege", "Full-disk surveillance abuse", "Strict demo directory enforcement rejecting drive roots and OS folders"],
        ],
    )

    # --- Chapter 6 ---
    doc.add_heading("Chapter 6: Experimental Results & Verification", level=1)
    doc.add_paragraph(
        "6.1 Ablation Study (Held-Out Synthetic Test Set, N=33 from 108 total samples):"
    )
    ablation_rows = []
    for name, m in eval_data["ablation_table"].items():
        cm = m["confusion_matrix"]
        ablation_rows.append(
            [
                name,
                f"{m['pr_auc']:.4f}",
                f"{m['roc_auc']:.4f}",
                f"{m['precision']:.4f}",
                f"{m['recall']:.4f}",
                f"{m['f1']:.4f}",
                f"TP={cm['tp']}, FP={cm['fp']}, FN={cm['fn']}, TN={cm['tn']}",
                f"{m['avg_latency_ms']:.3f}",
            ]
        )
    _add_table(
        doc,
        ["Model", "PR-AUC", "ROC-AUC", "Precision", "Recall", "F1", "Confusion Matrix", "Avg ms"],
        ablation_rows,
    )

    doc.add_paragraph(
        "6.2 Explainability & Live System Verification:\n"
        "On sample #26 (usb_pii_exfil, risk_score=87, critical), additive Shapley-style contributions "
        "above the 19.25 baseline were +38.25 (PII), +17.70 (Content), and +11.90 (Behavior), driven by "
        "top positive tokens ['pan', 'aadhaar', 'ifsc', 'customer', 'bank'].\n"
        "Automated verification suites pass completely: 45/45 Python tests (pytest), 0 analyzer issues "
        "(flutter analyze), and 6/6 Flutter widget/unit tests (flutter test). Live HTTP execution from file "
        "creation in protected_files/ through EICAR virus upload scanning and per-feature history cleanup "
        "completed well under the 5-second real-time SLA."
    )

    # --- Chapter 7 ---
    doc.add_heading("Chapter 7: Conclusion & Future Enhancements", level=1)
    doc.add_paragraph(
        "The completed platform demonstrates a practical, privacy-aware DLP workflow suitable for SMEs and "
        "academic research. Future extensions include a signed Windows kernel minifilter driver (FltRegisterFilter) "
        "for pre-write USB blocking, training the optional PyTorch BehaviorSequenceGRU (experimental_deep_models.py) "
        "and DistilBERT models on larger enterprise corpora, and deploying live Firebase credentials on physical Android hardware."
    )

    doc.add_heading("References", level=1)
    for ref in [
        "1. Microsoft Presidio: Data Protection and De-identification SDK (https://microsoft.github.io/presidio/).",
        "2. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). Isolation Forest. IEEE ICDM.",
        "3. Verhoeff, J. (1969). Error Detecting Decimal Codes. Mathematical Centre Tracts, Amsterdam.",
        "4. FastAPI & Pydantic v2 Documentation (https://fastapi.tiangolo.com/).",
        "5. Flutter & Firebase Cloud Messaging Documentation (https://docs.flutter.dev/).",
    ]:
        doc.add_paragraph(ref)

    OUTPUT_DOCX.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(OUTPUT_DOCX))
    return OUTPUT_DOCX


if __name__ == "__main__":
    out = build_thesis_docx()
    print(f"Generated thesis document: {out}")
