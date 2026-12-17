# Viva Demo Script & Presentation Guide

## 1. Pre-Demo Checklist
1. Ensure `.env` exists with strong `DLP_AGENT_API_KEY` and `DLP_JWT_SECRET`.
2. Ensure ML artifacts exist (`ml_engine/artifacts/content_classifier.joblib`, `behavior_isolation_forest.joblib`).
3. Keep synthetic test files ready (never use real Aadhaar/PAN numbers).

## 2. Live 5-Minute Demo Walkthrough
1. **Start Backend** (`uvicorn app.main:app --host 0.0.0.0 --port 8000`) and open Swagger UI (`http://127.0.0.1:8000/docs`).
2. **Start Windows Endpoint Agent** (`python -m dlp_agent.main --monitored-dir .\demo_monitored`).
3. **Benign Activity Check**: Drop `meeting_notes.txt` into `demo_monitored\`. Show `/api/v1/events` logs it with a low risk score and no false alert.
4. **USB + Indian PII Exfiltration Check**: Plug in a removable USB drive (or copy a synthetic CSV containing Verhoeff-valid Aadhaar + PAN onto the USB drive). Show:
   - Agent detects USB mount + write stabilization.
   - Presidio + TF-IDF run locally; **raw Aadhaar/PAN are masked** before reaching `/api/v1/events`.
   - Backend Isolation Forest + Risk Fusion produces a `critical` (`>= 85`) alert persisted DB-first.
5. **Mobile Response**: Open Flutter app (or API client), view Risk Breakdown (`PII 45%`, `Content 30%`, `Behavior 25%`), and click **Acknowledge** or **Simulate Quarantine**, then inspect `GET /api/v1/audit-logs`.

## 3. Expected Viva Questions & Answers
- **Q: Does your system block USB file copies at the OS level?**
  *A:* No. User-mode `watchdog` detects transfers and triggers real-time alerts; true OS blocking requires a kernel-mode Windows minifilter driver. Our app clearly marks the action as `simulated_quarantine`.
- **Q: How do you prevent false positives on 12-digit numbers?**
  *A:* Our custom `AadhaarRecognizer` validates candidates with the official **Verhoeff checksum** algorithm plus context keywords (`aadhaar`, `uidai`).
- **Q: How is Isolation Forest scored across incoming events?**
  *A:* Normalization bounds (`calib_low`, `calib_high`) are frozen during training on the baseline distribution (`behavior_model.py`), never recomputed per incoming batch.
- **Q: Why avoid sending full documents to the server?**
  *A:* Sending full confidential files creates a secondary leakage risk. PII detection and TF-IDF scoring execute locally on the endpoint and transmit only masked findings and metadata.

## 4. Recommended 12-Slide PPT Structure
1. Title & Team | 2. Problem Statement & Real-World DLP Gap | 3. Literature Survey Summary | 4. System Architecture | 5. Endpoint Agent & USB Write Monitoring | 6. Presidio + Indian PII (Verhoeff) | 7. TF-IDF+LR & Isolation Forest Calibration | 8. 0–100 Risk Fusion & Threat Model | 9. FastAPI + SQLite + DB-First FCM | 10. Flutter Mobile App (5 Screens) | 11. Ablation Results, PR-AUC & Latency (`evaluation_report.json`) | 12. Limitations, Future Work (Minifilter/DistilBERT) & Conclusion.
