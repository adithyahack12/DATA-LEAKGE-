# SentinelDLP (`AstraSentinex`) — AI-Driven Data Leakage Prevention, Cyber Threat Detection & Zero-Trust Platform

SentinelDLP is an end-to-end **Data Leakage Prevention (DLP)**, **Active Data Protection**, **Kernel/OS Security**, and **Zero-Trust Multi-Device** monitoring platform built with FastAPI, SQLite/PostgreSQL, scikit-learn, Microsoft Presidio, Python Watchdog endpoint agents, and Flutter.

---

## Core Architecture & Capabilities

- **Backend API, Showcase Website & Instant SOC Dashboard ([backend/](backend/), [website/](website/))**
  - FastAPI REST + WebSocket server (`/site/` showcase website, `/dashboard` SOC console, `/ws/telemetry`, `/ws/agent`, `/app` PWA when built).
  - Dual persistence via [database.py](backend/app/database.py): local **SQLite (WAL)** or cloud **PostgreSQL** (`DATABASE_URL` via `PostgresCompatConnection`).
  - Live Security Overview, 7-Day Risk Analytics, Entity & Attack Relationship Graph, Honeyfile Deception, Predictive Forecasting, Immutable Audit Trail (hash-chained logs), and Compliance Dossier export (HTML/PDF print).

- **AI / ML Detection & Threat Intelligence ([ml_engine/](ml_engine/))**
  - **On-Device PII Redaction**: Microsoft Presidio (`_BlankSpacyNlpEngine` offline fallback) with custom Indian **Aadhaar** (Verhoeff checksum validation), **PAN**, **IFSC**, credit-card, email, and credential detectors—masking sensitive values before upload.
  - **ML Sensitivity & Anomaly Engine**: Calibrated TF-IDF + Logistic Regression document classifier and Isolation Forest behavioral anomaly detector (`0–100` fused risk score).
  - **AI Task Copilot**: Grounded local telemetry analysis + optional **Google `gemini-4-hydrogen`** integration (`DLP_GEMINI_API_KEY`).

- **Active Data Protection & Zero-Trust Vault ([backend/app/data_protection/](backend/app/data_protection/))**
  - **Self-Protecting Files (`.sdlp`)**: AES-256-GCM authenticated encryption with HKDF-SHA256 envelope key wrapping (`DLP_DATA_MASTER_KEY`), user/device policies, expiry, and remote revocation.
  - **Secure Sandbox Viewer & Tokenization**: Dynamic watermarking, copy restrictions, tokenization/detokenization, SHA-256 file integrity baselines, version recovery, and database backups.

- **Kernel/OS Security, Network Defense & Device Scanning ([backend/app/kernel_os.py](backend/app/kernel_os.py), [system_scanner.py](backend/app/system_scanner.py))**
  - **Windows Kernel & OS Controls**: Defender AV CLI/Engine checks (`MpCmdRun.exe` / `Get-MpComputerStatus`), AMSI memory inspection (`amsi.dll`), WFP Firewall blocking (`netsh advfirewall`), UEFI Secure Boot & driver inventory.
  - **Network Defense & Moving-Target Defense (MTD)**: Real-time port scanning, high-risk listener detection & containment, NIC stability scoring, and ephemeral MTD IP/port rotation.
  - **Host Drive & PnP/MTP USB Hardware Monitoring**: Enumerates fixed/removable partitions (`C:`, `D:`, `E:`), plugged USB/MTP Android hardware (`WUDFRd` / `USBSTOR` / `WinUsb` on Windows, `/sys/bus/usb/devices` on Linux), and dynamically synced custom protected folders across drives.

- **Cross-Platform Endpoint Agents ([agent/](agent/))**
  - **Windows & Linux Monitors**: Watchdog protected-folder watching (`reload_dirs`), removable USB drive blocking/monitoring, PnP/MTP attach/detach alerts, clipboard PII/phishing detection, watched transfer-app monitoring, outbound network metadata, Linux `auth.log`/`journald`/`auditd`/`/sys/block` telemetry ([linux_monitor.py](agent/dlp_agent/linux_monitor.py)), Bluetooth SPP fallback relay, and encrypted offline event queue.
  - **Zero-Trust Cross-City Enrollment ([enrollment.py](agent/dlp_agent/enrollment.py))**: Single/multi-use admin invite tokens, per-device `sd_dev_` tokens, issued X.509 client certificates, and HMAC-SHA256 signed remote commands with nonce/expiry replay protection.

- **Browser Upload Guard & Mobile App ([browser_extension/](browser_extension/), [mobile_app/](mobile_app/))**
  - Chrome/Edge upload inspection (`/api/v1/browser/upload-check`) synced across paired devices.
  - Flutter app (Android + Responsive Web PWA) with QR device pairing, real-time alerts, Light/Dark themes (4 accent colors), Data Vault Sandbox, Host Drives manager, and Firebase FCM push support.

---

## Quick Launch (Windows)

```cmd
cd /d "e:\major project"
run          &:: Starts Backend (:8000) + Endpoint Agent + Flutter Web PWA (:8080) + Tray Icon
run console  &:: Opens Backend and Agent in separate console windows
run https    &:: Starts Backend & Tray in local HTTPS/TLS mode
run webdev   &:: Starts Flutter Web dev server on :8090
run test     &:: Runs Python pytest suite + Flutter analyze & widget tests
run verify   &:: Runs live end-to-end HTTP verification
run stop     &:: Stops running SentinelDLP processes
```

---

## Manual Setup & Local Run

1. **Configure Environment:**
   ```cmd
   call .venv\Scripts\activate.bat
   copy .env.example .env
   ```
   Set strong values for `DLP_AGENT_API_KEY`, `DLP_JWT_SECRET`, and optionally `DLP_GEMINI_API_KEY`.

2. **Train/Refresh ML Models (artifacts already pre-included in `ml_engine/artifacts/`):**
   ```cmd
   set PYTHONPATH=ml_engine
   .venv\Scripts\python.exe -m dlp_ml.train
   ```

3. **Start Backend & Endpoint Agent:**
   ```cmd
   cd /d backend
   ..\.venv\Scripts\uvicorn.exe app.main:app --host 0.0.0.0 --port 8000 --log-level warning
   ```
   In a second terminal:
   ```cmd
   set PYTHONPATH=agent;ml_engine
   .venv\Scripts\python.exe -m dlp_agent.main --backend-url http://127.0.0.1:8000
   ```

---

## Cross-City / Linux Remote Enrollment

1. Sign in to `/dashboard` as Admin → open **Endpoints → Zero-Trust Remote PC Enrollment** and click **Generate Invite Token**.
2. On any remote Windows or Linux host (different Wi-Fi, hotspot, or city):
   ```bash
   PYTHONPATH=agent:ml_engine python3 -m dlp_agent.enroll --server https://<your-server-url> --token <INVITE_TOKEN>
   PYTHONPATH=agent:ml_engine python3 -m dlp_agent.main
   ```
   The agent stores only its device-scoped credential and X.509 certificate in `agent/.agent_identity.json` + `agent/certs/` and connects outbound over `WSS` without opening any inbound PC ports or sharing `DLP_AGENT_API_KEY`.

---

## Cloud Deployment on Render ([render.yaml](render.yaml))

1. Push this repository to GitHub (`main`).
2. In Render Dashboard → **New + → Blueprint**, connect your repository (`render.yaml` provisions the `astrasentinex` Python web service + `astrasentinex-db` PostgreSQL database automatically).
3. Enter your optional `DLP_GEMINI_API_KEY` when prompted (other keys auto-generate via `generateValue: true`), then deploy and open `https://<your-service>.onrender.com/dashboard`.

---

## Android App & APK Builds

- **Mobile Web PWA (Zero-Install):** Open `http://<LAN_IP>:8080/` locally or scan the QR code under **Endpoints → Connect a Device via QR or Link**.
- **Cloud APK Build (GitHub Actions):** Pushing changes in `mobile_app/` to `main` (or triggering **Build SentinelDLP Android APK** in GitHub Actions via [.github/workflows/android-apk.yml](.github/workflows/android-apk.yml)) compiles a release APK (`SentinelDLP-Android-APK` artifact).
- **Local APK Build (requires Android Studio / Android SDK):**
  ```cmd
  cd /d mobile_app
  flutter pub get
  flutter build apk --release --dart-define=DLP_API_BASE_URL=https://astrasentinex.onrender.com
  ```
  Once compiled to `mobile_app/build/app/outputs/flutter-apk/app-release.apk`, `/download/sentineldlp.apk` serves it automatically.

---

## Verification & Benchmarks

```cmd
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe scripts\benchmark_sla.py
cd mobile_app && flutter analyze && flutter test
```
See [docs/benchmark_report.md](docs/benchmark_report.md) for measured latency and synthetic evaluation metrics.
