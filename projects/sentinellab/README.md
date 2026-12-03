# SentinelLab 🛡️

**Explainable, offline cybersecurity anomaly detection prototype.**

An original Python project that detects suspicious patterns in authorized security event logs. Every alert has an evidence window, risk score and human-readable explanation. It uses standard-library-only, deterministic heuristic analysis; it does **not** claim to be a trained AI model.

## Features

- Local and offline event analysis
- Failed authentication burst detection
- Success-after-failures detection
- Actor IP diversity context
- Action diversity (Shannon entropy)
- Risk ranking and JSON export

## Run

Python 3.10+:

```bash
cd projects/sentinellab
python -m sentinel_lab sample_events.json
python -m unittest discover -s tests -v
```

The package folder is local to this project. No external packages or API keys are required.

## Input format

A JSON array of objects with five fields: `timestamp` (timezone-aware ISO 8601), `actor`, `ip`, `action`, and `status`.

Example:

```json
{"timestamp":"2026-01-01T10:00:00Z","actor":"demo-user","ip":"192.0.2.42","action":"login","status":"failure"}
```

## Risk model

Events are grouped by actor, IP and 10-minute UTC buckets (configurable). Scores sum the following transparent signals, capped at 100:

| Signal | Points |
| --- | ---: |
| >=5 failed login attempts | 35–55 |
| Login success after >=2 failures | +25 |
| Same actor seen across IPs with suspicious failures | +10 |
| >=4 unique actions with entropy >=1.5 | +15 |

Only scores >=25 appear in the report. Low=25–44, medium=45–69, high=70–100. **These are triage labels, not attack probabilities.**

## Privacy and safety

Use synthetic or properly authorized logs. It never makes network requests, performs scans, blocks users or modifies systems.

## Limitations

Fixed buckets can split a burst; heuristics have not been benchmarked against labeled threats. Future research could compare sliding-window signals and actual ML baselines such as Isolation Forest, using appropriately licensed and anonymized datasets.

Created as an independently implemented portfolio prototype, December 2026.
