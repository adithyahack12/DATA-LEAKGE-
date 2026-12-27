# SentinelDLP — SLA, Latency & Accuracy Benchmark Report

> **Scope Disclosure:** Measurements below were captured on `Local ASGI TestClient + SQLite + Trained TF-IDF/Presidio`. Classification accuracy uses a synthetic evaluation corpus (10 leakage/malware-policy test samples + 10 benign samples) rather than production enterprise traffic; network transport uses local ASGI in-process TestClient (`0 ms` WAN RTT).

## 1. End-to-End Cloud Ingestion SLA (`< 5,000 ms` Target)

| Pipeline Stage | Average (ms) | p95 (ms) | Max (ms) | Status |
|---|---:|---:|---:|---|
| Presidio + Custom Verhoeff PII Scan | 18.97 ms | 18.69 ms | — | PASS |
| TF-IDF + Logistic Regression Sensitivity ML | 6.3 ms | 6.06 ms | — | PASS |
| Static Malware & Entropy Inspector | 0.45 ms | — | — | PASS |
| E2E `POST /api/v1/events` -> Risk -> Alert DB | 93.81 ms | 120.54 ms | 290.26 ms | **PASS (< 5000 ms SLA)** |
| Live `/ws/telemetry` Alert Broadcast Delta | 107.29 ms | — | — | PASS |

## 2. Offline Encrypted Queue Recovery

- **Queued Events:** 25 events buffered locally during simulated backend outage
- **Flush Outcome:** 25 / 25 replayed in **79.02 ms** (`0` remaining/dropped)

## 3. Synthetic Evaluation Accuracy (20 Labeled Cases)

| Metric | Value | Confusion Counts |
|---|---:|---|
| Precision | **1.0** | TP: 10 / FP: 0 |
| Recall | **1.0** | TN: 10 / FN: 0 |
| F1-Score | **1.0** | — |
| False-Positive Rate | **0.0** | — |

## 4. Process Resource Footprint (`psutil`)

- **Resident Set Size (RSS):** 264.36 MB
- **Virtual Memory Size (VMS):** 939.02 MB
- **Measured Process CPU:** 0.0%
