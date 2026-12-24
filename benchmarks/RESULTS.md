# VexGuard Benchmark Results

Measured across **27 adversarial attack vectors** and **15 benign false-positive controls** (plus 100 steady-state throughput samples).

| Metric | Measured Result |
| :--- | :---: |
| **Attack Recall (TPR)** | **100.0%** (27/27) |
| **Precision** | **100.0%** |
| **F1 Score** | **100.0%** |
| **False-Positive Rate (FPR)** | **0.0%** (0/15) |
| **Corpus Latency p50 / p95 / p99** | **0.159ms / 1.513ms / 8.133ms** |
| **Steady-State Latency p50 / p95** | **0.03ms / 0.05ms** |

Run `npm run benchmark` anytime to reproduce these numbers locally.
