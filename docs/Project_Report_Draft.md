# B.Tech Major Project Report Draft

## Title
**AI-Driven Intelligent Data Leakage Prevention and Risk Assessment System with Real-Time Mobile Threat Alerts**

---

## Abstract
Traditional enterprise Data Loss Prevention (DLP) systems rely heavily on static regex signatures and lack accessible real-time analyst triage workflows. This project implements a modular, privacy-preserving endpoint monitoring and risk-scoring platform combining a Windows user-mode Python agent, an on-device PII/NLP engine (Microsoft Presidio with Indian Aadhaar Verhoeff validation, PAN/IFSC recognizers, and TF-IDF + Logistic Regression), a server-side calibrated Isolation Forest behavioral anomaly detector, a FastAPI + SQLite ingestion backend with JWT authentication and DB-first Firebase Cloud Messaging (FCM) alerts, and a 5-screen Flutter Android console. On a reproducible 108-sample synthetic evaluation dataset (`33` held-out test cases), the fused risk engine achieves **PR-AUC = 0.8514**, **ROC-AUC = 0.9062**, **Recall = 1.0000**, and **F1 = 0.9143** (avg inference `30.71 ms`), outperforming the keyword baseline (`PR-AUC = 0.6723`, `F1 = 0.6667`) while keeping raw sensitive document content off the network.

---

## 1. System Architecture & Key Design Decisions
1. **Privacy-Preserving Local Extraction (`agent/dlp_agent/extractor.py`)**:
   - Supports `.txt`, `.pdf`, `.docx`, and `.csv` with `utf-8-sig` BOM handling.
   - Waits for file-write stabilization (`st_size` and `st_mtime_ns` unchanged across consecutive polls) before reading.
   - Executes Presidio PII detection and TF-IDF classification locally on the endpoint so raw Aadhaar/PAN/email strings never travel to the backend.
2. **Removable USB Write Monitoring (`agent/dlp_agent/usb_monitor.py`)**:
   - Detects Windows `DRIVE_REMOVABLE` volumes (`GetDriveTypeW == 2`), emits `usb_connected` / `usb_disconnected`, and dynamically attaches Watchdog observers to monitor file writes on mounted USB drives.
3. **Fixed Training-Time Calibration (`ml_engine/dlp_ml/behavior_model.py`)**:
   - Isolation Forest anomaly bounds (`calib_low = -0.1988`, `calib_high = 0.2046`) are frozen from training baseline percentiles rather than recomputed per inference batch.
4. **DB-First Notification Integrity (`backend/app/main.py`, `backend/app/fcm_service.py`)**:
   - Alerts are committed to SQLite first so FCM payloads carry the real integer database `alert_id` and deep-link route (`/alerts/{id}`).
5. **Detection vs. Prevention Honesty (`docs/Threat_Model.md`)**:
   - User-mode `watchdog` provides post-write detection telemetry. Mobile **Simulate Quarantine / Block** records `simulated_quarantine` in `audit_logs` rather than claiming kernel-mode minifilter blocking.

---

## 2. Experimental Results & Ablation Study
Evaluated on `ml_engine/artifacts/features_dataset.csv` (`N=108`: `75` train / `33` held-out test, `54` leakage positive / `54` normal negative):

| Model / Configuration | PR-AUC | ROC-AUC | Precision | Recall | F1 | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Keyword Baseline | 0.6723 | 0.7224 | 0.8182 | 0.5625 | 0.6667 | 0.003 |
| Presidio PII Only | 0.6620 | 0.6526 | 1.0000 | 0.2500 | 0.4000 | 10.679 |
| Isolation Forest Only (Calibrated) | 0.8483 | 0.7941 | 0.5333 | 1.0000 | 0.6957 | 17.724 |
| TF-IDF + Logistic Regression | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 2.255 |
| HistGradientBoosting (Tabular) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 3.480 |
| **Full Risk Fusion Engine** | **0.8514** | **0.9062** | **0.8421** | **1.0000** | **0.9143** | **30.712** |

*Note:* The Full Risk Fusion Engine intentionally enforces a `>= 60` (`high`) visibility alert on removable USB writes, explaining the 3 USB-benign flagged cases (`tn=14, fp=3, fn=0, tp=16`) while guaranteeing zero missed threats (`Recall = 1.0000`).

### Explainability (Additive Feature Contributions)
Example from `evaluation_report.json` (`sample_id=26`, `usb_pii_exfil`, `risk_score=87`, `critical`):
- Expected Baseline Score: `19.25`
- PII Contribution (`0.45` weight): `+38.25`
- Content Contribution (`0.30` weight): `+17.70`
- Behavior Contribution (`0.25` weight): `+11.90`
- Top Positive Tokens: `["pan", "aadhaar", "ifsc", "customer", "bank"]`

---

## 3. Future Enhancements
- Windows kernel minifilter driver (`FltRegisterFilter`) for real-time pre-write USB transfer blocking.
- Optional deep sequence & transformer models (`BehaviorSequenceGRU` in `experimental_deep_models.py` using `BCEWithLogitsLoss`, and DistilBERT) for richer cross-document context.
- Live Firebase project (`google-services.json` + service-account JSON) and Android APK release testing.
