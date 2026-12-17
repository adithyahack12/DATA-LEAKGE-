# AI-Driven Intelligent Data Leakage Prevention & Risk Assessment System
### Final B.Tech Viva Presentation Deck (14 Slides)

---

## Slide 1 — Title Slide
- **Title:** AI-Driven Intelligent Data Leakage Prevention and Risk Assessment System with Real-Time Mobile Threat Alerts
- **Team:** `[Student Name / Roll No.]` • **Guide:** `[Guide Name]`
- **Department:** Computer Science & Engineering (2026)

---

## Slide 2 — Problem Statement & Motivation
- Insider leaks & accidental USB transfers expose Aadhaar, PAN, payroll, and source code.
- Legacy DLP tools rely on rigid regex patterns -> high false positives & zero behavioral context.
- Security analysts lack instant mobile visibility and explainable risk scores.

---

## Slide 3 — Objectives
1. Monitor Windows folders (`created`, `modified`, `moved`) and removable USB file writes.
2. Extract `.txt`, `.pdf`, `.docx`, and `.csv` text **locally** with write-stabilization waits.
3. Detect Indian & global PII (Verhoeff-validated Aadhaar, PAN, IFSC) without sending raw documents upstream.
4. Fuse PII + Content ML + Behavioral Anomaly into an explainable `0–100` risk score.
5. Deliver real-time alerts & response actions via FastAPI, SQLite, FCM, and a 5-screen Flutter console.

---

## Slide 4 — End-to-End System Architecture
```mermaid
flowchart LR
    EP["Windows Endpoint Agent (Watchdog + USB + Extractor + Presidio + TF-IDF)"] -->|"HTTPS X-API-Key (Masked Findings Only)"| API["FastAPI Backend"]
    API --> ML["Calibrated Isolation Forest + 0-100 Risk Fusion"]
    ML --> DB[("SQLite DB: events, alerts, audit_logs, users, device_tokens")]
    DB -->|"Real alert_id after commit"| FCM["Firebase Cloud Messaging"]
    FCM --> APP["5-Screen Flutter Console (JWT Auth)"]
    APP -->|"Acknowledge / Escalate / Simulate Quarantine"| API
```

---

## Slide 5 — Key Technical Corrections Over Initial Blueprint
| Area | Pitfall Avoided | Our Implementation |
|---|---|---|
| Aadhaar Regex | Random 12-digit false positives | Official **Verhoeff checksum** validation |
| USB Monitoring | Mount event misses copied files | Attach Watchdog to `DRIVE_REMOVABLE` roots |
| File Watcher | Partial reads during copy | Poll `st_size` & `st_mtime_ns` until stable |
| Isolation Forest | Per-batch percentile drift | **Frozen training-time calibration** |
| Alert Notifications | Push arrives before DB commit | Commit SQLite first; pass real `alert_id` |
| Enforcement Claim | User-mode cannot block OS writes | Clearly labeled `simulated_quarantine` |

---

## Slide 6 — Windows Endpoint Agent (`agent/`)
- Restricted to configured `demo_monitored/` (rejects `C:\`, `C:\Windows`, `C:\Users`).
- Supports `.txt`, `.csv`, `.pdf`, and `.docx` with `utf-8-sig` BOM handling.
- Dynamically detects Windows `DRIVE_REMOVABLE` drives via `kernel32.GetDriveTypeW`.
- Pre-warms Presidio & TF-IDF at startup for sub-second first-event response.

---

## Slide 7 — Local PII & Content Classification (`ml_engine/`)
- **Presidio + Custom Indian Recognizers**: `IN_AADHAAR` (Verhoeff), `IN_PAN`, `IN_IFSC`, `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `PERSON`.
- **On-Device Redaction**: Masks sensitive values (`XXXX-XXXX-2341`, `[REDACTED_PAN]`) before HTTP POST.
- **TF-IDF (1–2 n-grams) + Logistic Regression**: Holdout accuracy `1.0000`, F1 `1.0000`, avg `2.255 ms`.

---

## Slide 8 — Behavioral Anomaly & 0–100 Risk Fusion
- **Isolation Forest** (7 features: hour, off-hours flag, USB channel, `log(size)`, `log(words)`, PII count, content prob).
- Frozen training bounds: `calib_low = -0.1988`, `calib_high = 0.2046` (F1 = `0.9756`).
- **Weighted Risk Fusion**:
  - `0.45 * PII + 0.30 * Content + 0.25 * Behavior`
  - Policy escalation floors (`>= 85` `critical` for high-risk PII on USB).

---

## Slide 9 — FastAPI Backend, JWT Auth & FCM (`backend/`)
- SQLite (WAL mode, FK constraints): `endpoint_events`, `alerts`, `audit_logs`, `users`, `device_tokens`.
- Dual Auth: `X-API-Key` (`secrets.compare_digest`) for endpoint agent; `PBKDF2-SHA256` + `HS256 JWT` for mobile analysts.
- DB-first FCM dispatch + Swagger UI (`/docs`) + CORS support for Flutter Web.

---

## Slide 10 — 5-Screen Flutter Console (`mobile_app/`)
1. **Login / Registration Screen** (configurable backend URL + secure storage)
2. **Threat Monitor Dashboard** (KPIs, severity chips, live feed, auto-polling)
3. **Alert Detail Screen** (0–100 score, component bars, masked PII, Acknowledge / Escalate / Simulated Quarantine)
4. **Endpoint Telemetry Events Screen** (`demo_folder` vs `usb_drive` filter)
5. **Audit Trail & Settings Screen** (immutable action history & session status)

---

## Slide 11 — Ablation Study & Metrics (`evaluation_report.json`)
| Model | PR-AUC | ROC-AUC | Precision | Recall | F1 | Avg ms |
|---|---:|---:|---:|---:|---:|---:|
| Keyword Baseline | 0.6723 | 0.7224 | 0.8182 | 0.5625 | 0.6667 | 0.003 |
| Presidio PII Only | 0.6620 | 0.6526 | 1.0000 | 0.2500 | 0.4000 | 10.679 |
| Isolation Forest Only | 0.8483 | 0.7941 | 0.5333 | 1.0000 | 0.6957 | 17.724 |
| **Full Risk Fusion Engine** | **0.8514** | **0.9062** | **0.8421** | **1.0000** | **0.9143** | **30.712** |

---

## Slide 12 — Explainability & Live Performance
- **Shapley-style Attribution** (Sample #26, `risk_score = 87`, `critical`):
  - Baseline: `19.25` | PII: `+38.25` | Content: `+17.70` | Behavior: `+11.90`
  - Top tokens: `pan`, `aadhaar`, `ifsc`, `customer`, `bank`
- **Live End-to-End Output**: `live_payroll_kyc.csv` detected in **`1295.96 ms`** (`< 5 s` target), generating Alert `#4` (`risk_score: 90`, `critical`).

---

## Slide 13 — Security Verification & Test Coverage
- **34/34 Python Tests (`pytest`)**: API auth, ML models, E2E integration, JWT tampering (`alg=none`/expired), SQLi resistance, CORS, PII non-leakage.
- **5/5 Flutter Tests & `flutter analyze` (`No issues found!`)**.
- **One-Command Runner (`cmd.exe`)**: `run`, `run test`, `run verify`, `run stop`.

---

## Slide 14 — Limitations & Future Scope
- **Limitation:** User-mode Watchdog is detection-only; true OS transfer prevention requires a kernel minifilter driver (`FltRegisterFilter`).
- **Future Scope:** Kernel minifilter enforcement, PyTorch `BehaviorSequenceGRU` (`BCEWithLogitsLoss`, fixed in `experimental_deep_models.py`) + DistilBERT, and live Android phone FCM hardware demo.

> **Speaker Tip:** Keep `http://127.0.0.1:8090` and `http://127.0.0.1:8000/docs` open during the live demo and drop a synthetic file into `demo_monitored\` to show real-time detection in under 1.5 seconds.
