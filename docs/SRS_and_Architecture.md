# Software Requirements Specification (SRS) & System Architecture

## 1. Project Overview
**Title:** AI-Driven Intelligent Data Leakage Prevention and Risk Assessment System with Real-Time Mobile Threat Alerts.

## 2. Functional Requirements
1. **Endpoint Monitoring (`agent/`)**
   - Monitor a designated demo folder (`demo_monitored/`) for `created`, `modified`, and `moved` file events.
   - Wait until file writes stabilize before reading or hashing.
   - Detect Windows removable USB drives (`GetDriveTypeW == DRIVE_REMOVABLE`) and attach live Watchdog file-write observers to mounted drives.
   - Extract text and metadata locally from `.txt`, `.pdf`, `.docx`, and `.csv`.
2. **AI/ML Detection & Risk Fusion (`ml_engine/`)**
   - Run Microsoft Presidio + custom Indian `IN_AADHAAR` (Verhoeff checksum), `IN_PAN`, and `IN_IFSC` recognizers on the endpoint and transmit only masked findings.
   - Classify document text confidentiality via TF-IDF + Logistic Regression.
   - Detect behavioral anomalies via Isolation Forest using frozen training-time calibration bounds.
   - Fuse PII (`45%`), Content (`30%`), and Behavior (`25%`) into a `0–100` risk score with explainable evidence.
3. **Backend & Notification Pipeline (`backend/`)**
   - Persist `endpoint_events`, `alerts`, `audit_logs`, `users`, and `device_tokens` in SQLite.
   - Protect agent ingestion with `X-API-Key` and mobile endpoints with HS256 JWT (`Authorization: Bearer`).
   - Persist alerts to SQLite **before** dispatching Firebase Cloud Messaging (FCM) notifications containing the real integer `alert_id`.
4. **Mobile Console (`mobile_app/`)**
   - Five Flutter screens: Login/Register, Dashboard (KPIs & alert feed), Alert Detail (0–100 score breakdown + actions), Endpoint Telemetry Events, and Audit Trail & Settings.

## 3. System Architecture
```mermaid
flowchart LR
    Agent["Windows Endpoint Agent (Watchdog + USB + Extractor + Presidio + TF-IDF)"] -->|"HTTPS JSON (X-API-Key, masked PII only)"| API["FastAPI Backend"]
    API --> IF["Isolation Forest + 0-100 Risk Fusion"]
    IF --> DB[("SQLite DB (events, alerts, audit_logs, users, device_tokens)")]
    DB -->|"Committed alert_id"| FCM["Firebase Cloud Messaging"]
    FCM --> Mobile["Flutter Android App (5 Screens, JWT Auth)"]
    Mobile -->|"Acknowledge / Escalate / Simulate Quarantine"| API
```

## 4. Non-Functional & Security Constraints
- Never hardcode API keys, JWT secrets, or Firebase service-account credentials.
- Never monitor system drive roots (`C:\`, `C:\Windows`).
- User-mode Watchdog is a detection mechanism; `simulate_block` records a simulated quarantine state and is explicitly documented as non-kernel enforcement.
