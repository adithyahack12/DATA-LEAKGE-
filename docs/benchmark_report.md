# SentinelDLP — SLA, Latency & Accuracy Benchmark Report

> **Scope Disclosure:** Measurements below were captured on `Local ASGI TestClient + SQLite + Trained TF-IDF/Presidio`. Classification accuracy uses a synthetic evaluation corpus (10 leakage/malware-policy test samples + 10 benign samples) rather than production enterprise traffic; network transport uses local ASGI in-process TestClient (`0 ms` WAN RTT).

## 1. End-to-End Cloud Ingestion SLA (`< 5,000 ms` Target)

| Pipeline Stage | Average (ms) | p95 (ms) | Max (ms) | Status |
|---|---:|---:|---:|---|
| Presidio + Custom Verhoeff PII Scan | 5.7 ms | 5.26 ms | — | PASS |
| TF-IDF + Logistic Regression Sensitivity ML | 2.0 ms | 4.04 ms | — | PASS |
| Static Malware & Entropy Inspector | 0.16 ms | — | — | PASS |
| E2E `POST /api/v1/events` -> Risk -> Alert DB | 31.98 ms | 44.51 ms | 62.83 ms | **PASS (< 5000 ms SLA)** |
| Live `/ws/telemetry` Alert Broadcast Delta | 36.9 ms | — | — | PASS |

## 2. Offline Encrypted Queue Recovery

- **Queued Events:** 25 events buffered locally during simulated backend outage
- **Flush Outcome:** 25 / 25 replayed in **16.45 ms** (`0` remaining/dropped)

## 3. Synthetic Evaluation Accuracy (20 Labeled Cases)

| Metric | Value | Confusion Counts |
|---|---:|---|
| Precision | **1.0** | TP: 10 / FP: 0 |
| Recall | **1.0** | TN: 10 / FN: 0 |
| F1-Score | **1.0** | — |
| False-Positive Rate | **0.0** | — |

## 4. Process Resource Footprint (`psutil`)

- **Resident Set Size (RSS):** 266.78 MB
- **Virtual Memory Size (VMS):** 941.82 MB
- **Measured Process CPU:** 0.0%
