# Security Threat Model (STRIDE) & Architectural Limitations

## 1. Trust Boundaries
1. **Windows Endpoint (`agent/`)**: User-mode process monitoring only the configured `demo_monitored` folder and mounted removable USB drives.
2. **Backend API (`backend/`)**: Authenticated boundary (`X-API-Key` for agent ingestion; HS256 JWT for mobile users).
3. **Mobile Client (`mobile_app/`)**: Untrusted network edge storing JWTs in `flutter_secure_storage`.

## 2. STRIDE Analysis & Mitigations

| Threat | Target | Mitigation Implemented |
|---|---|---|
| **Spoofing** | Backend API | Constant-time `secrets.compare_digest` check on `X-API-Key`; PBKDF2-HMAC-SHA256 (`200k` rounds) + HS256 JWT for mobile analysts. |
| **Tampering** | Alert / Audit History | Immutable `audit_logs` table records every event ingestion, alert creation, and operator response (`acknowledge`, `escalate`, `simulate_block`). |
| **Repudiation** | Operator Actions | Authenticated JWT username is recorded as `actor` in `audit_logs`. |
| **Information Disclosure** | Telemetry Payload | Raw documents never leave the endpoint; `PiiDetector` masks Aadhaar/PAN/IFSC/Email before transmission, and `redact_preview` strips raw identifiers. |
| **Denial of Service** | File Watcher / DB | Debouncing, background worker queue, transient temp-file filtering (`~$*`, `.tmp`), bounded preview length, and SQLite WAL mode. |
| **Elevation of Privilege** | File System Access | Agent refuses drive roots (`C:\`) and OS directories (`C:\Windows`, `C:\Users`); runs strictly in user mode on a demo directory. |

## 3. Explicit Detection vs. Prevention Boundary (Viva Defense)
- A Python `watchdog` observer uses Windows `ReadDirectoryChangesW` in user mode, meaning it receives notifications **after** files are created, modified, or moved.
- True kernel-level transfer blocking requires a signed Windows **minifilter driver** (`FltRegisterFilter`).
- Therefore, the mobile **Simulate Quarantine / Block** button updates alert status to `simulated_quarantine` and writes an audit record (`simulated_enforcement: true`), without falsely claiming OS kernel blocking.
