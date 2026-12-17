# AI-Driven Intelligent Data Leakage Prevention (Phases 1–3)

## Scope Implemented
- **Phase 1 — Endpoint Agent & FastAPI + SQLite Backend (`agent/`, `backend/`)**
  - Watchdog observer restricted to `./demo_monitored` (drive roots and OS folders rejected), capturing `created`, `modified`, and `moved` events with write-stabilization waits.
  - Windows removable USB drive detection (`GetDriveTypeW == DRIVE_REMOVABLE`) with live Watchdog attachment to monitor file writes on mounted USB drives.
  - Local text/metadata extraction for `.txt`, `.pdf`, `.docx`, and `.csv` with bounded redacted previews.
  - FastAPI + SQLite backend (`POST /api/v1/events`, `GET /api/v1/events`, `GET /api/v1/alerts`, `GET /api/v1/alerts/{id}`, `POST /api/v1/alerts/{id}/action`, `GET /api/v1/audit-logs`, `GET /api/v1/stats`).
- **Phase 2 — AI/ML Detection & Risk Fusion Engine (`ml_engine/`)**
  - **Local PII Detection**: Microsoft Presidio + custom `IN_AADHAAR` (Verhoeff checksum validation), `IN_PAN`, and `IN_IFSC` recognizers. Raw PII is masked on-device before telemetry leaves the endpoint.
  - **Content Classification**: TF-IDF (1–2 n-grams) + Logistic Regression trained on a documented synthetic confidential-vs-normal dataset.
  - **Behavioral Anomaly Detection**: Isolation Forest + StandardScaler with **fixed training-time calibration** (never recomputed per inference batch).
  - **Risk Score Fusion**: Weighted `0–100` score (`0.45 * PII + 0.30 * Content + 0.25 * Behavior`) plus USB+PII policy escalation floors and explainable evidence.
- **Phase 3 — JWT Auth, DB-First FCM Notifications & Flutter Android App (`mobile_app/`)**
  - **JWT Mobile Auth**: `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `GET /api/v1/auth/me` using salted PBKDF2-HMAC-SHA256 password hashes and HS256 JWTs (`DLP_JWT_SECRET`).
  - **FCM Push Notifications**: `POST /api/v1/mobile/devices/register` stores mobile FCM tokens; alerts are committed to SQLite **first** so FCM payloads carry the real persisted `alert_id` (dry-run mode when `DLP_FIREBASE_CREDENTIALS_PATH` is unset).
  - **Flutter Android App (`mobile_app/`)**: Login/registration, live KPI dashboard, severity filters, risk score breakdown, masked PII findings, FCM tap navigation, and Acknowledge / Escalate / Simulated Quarantine actions.

> **Limitation Note:** A user-mode Watchdog watcher provides detection and telemetry only. The `simulate_block` alert action records a `simulated_quarantine` status in SQLite and audit logs; it does not enforce kernel-level OS file transfer blocking.

## Quick One-Command Launch (Command Prompt `cmd.exe`)

```cmd
cd /d "e:\major project"
run          &:: Starts Backend + Endpoint Agent + opens http://localhost:8000/dashboard
run android  &:: Starts Backend + Endpoint Agent + Flutter Android app
run test     &:: Runs all 37 Python tests + Flutter analyze/tests
run stop     &:: Stops running SentinelDLP processes
```

## Manual Setup & Execution (Command Prompt `cmd.exe`)

1. Activate the virtual environment and copy `.env.example` to `.env`:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   Copy-Item .env.example .env
   ```
   Edit `.env` and set strong local values for `DLP_AGENT_API_KEY` and `DLP_JWT_SECRET`.

2. Train and calibrate the Phase 2 ML models (creates `ml_engine/artifacts/*.joblib` and `training_metrics.json`):
   ```powershell
   $env:PYTHONPATH = "ml_engine"
   .\.venv\Scripts\python.exe -m dlp_ml.train
   ```

3. Start the FastAPI backend (Terminal 1):
   ```powershell
   cd backend
   ..\.venv\Scripts\uvicorn.exe app.main:app --host 0.0.0.0 --port 8000 --reload
   ```

4. Start the Windows endpoint agent (Terminal 2):
   ```powershell
   $env:PYTHONPATH = "agent;ml_engine"
   .\.venv\Scripts\python.exe -m dlp_agent.main --monitored-dir .\demo_monitored --backend-url http://127.0.0.1:8000
   ```

5. Run the Flutter Android app (requires Flutter SDK + Android SDK):
   ```powershell
   cd mobile_app
   flutter pub get
   # For Android Emulator (10.0.2.2 maps to host localhost):
   flutter run
   # Or for a physical Android phone on the same Wi-Fi:
   flutter run --dart-define=DLP_API_BASE_URL=http://<YOUR_LAPTOP_LAN_IP>:8000
   ```
   *(Optional)* To enable live Firebase push notifications, place your Firebase `google-services.json` in `mobile_app/android/app/` (never commit secrets) and set `DLP_FIREBASE_CREDENTIALS_PATH` in `.env`. Without Firebase credentials, the mobile app still works via live 10-second polling and pull-to-refresh.

6. Run backend & agent automated tests:
   ```powershell
   .\.venv\Scripts\pytest.exe
   ```
