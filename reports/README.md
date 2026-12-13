# Component reports

These reports explain each finished part of MeshPay in plain language: **what it
is**, **how it works**, and **how it connects to the other features**. They are
written to be read in order, but each one stands alone.

| # | Report | Covers |
| --- | --- | --- |
| 01 | [Cryptography and packets](01-cryptography-and-packets.md) | RSA-OAEP, AES-GCM, Ed25519, RSA-PSS, payload rules, envelope layout |
| 02 | [Bank settlement and idempotency](02-bank-settlement-and-idempotency.md) | Ordered checks, atomic packet-ID reservation, nonce/TTL, receipts, accounts, HTTP transport |
| 03 | [Mesh network and demo](03-mesh-network-and-demo.md) | Nodes, store-and-forward, topologies, delivery metrics, narrative demo |
| 04 | [Attack suite](04-attack-suite.md) | Ten adversarial scenarios and what each one proves |
| 05 | [Fraud detection](05-fraud-detection.md) | Features, explainable scoring, synthetic dataset, metrics and threshold choice |
| 06 | [Experiments and charts](06-experiments-and-charts.md) | Experiment design, Wilson intervals, chart/CSV/JSON inventory, results |
| 07 | [Dashboard and CLI](07-dashboard-and-cli.md) | Every command and every dashboard tab |
| 08 | [Testing and verification](08-testing-and-verification.md) | 59 tests, the 50-thread race, how to reproduce |
| 09 | [Project summary and limitations](09-project-summary-and-limitations.md) | End-to-end data flow, design rationale, honest scope |

## Verification snapshot

Run from the project root with `.\.venv\Scripts\python.exe`:

| Check | Command | Result |
| --- | --- | --- |
| Tests | `-m pytest -q` | 59 passed in ~48 s |
| Attacks | `-m meshpaysim attack` | 10/10 passed |
| Demo | `-m meshpaysim demo` | APPROVED, 2 uploads, 1 duplicate, receipt verified |
| HTTP demo | `-m meshpaysim demo --http` | APPROVED over localhost HTTP |
| Experiments | `-m meshpaysim simulate --trials 60` | 7 charts + JSON/CSV written |
| Dashboard | `streamlit run dashboard.py` | six tabs, exercised with Streamlit's `AppTest` |
