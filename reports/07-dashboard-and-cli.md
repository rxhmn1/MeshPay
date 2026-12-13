# 07 — Dashboard and CLI

**Files:** `dashboard.py`, `meshpaysim/cli.py`, `meshpaysim/__main__.py`

## Why two interfaces

The CLI is for reproducibility and automation: every run is scriptable, exits with a
useful status code, and can emit JSON. The Streamlit dashboard is for exploration:
adjust parameters, see the topology and ledger, run attacks and experiments on demand.

Both are thin layers. Neither re-implements cryptography, settlement, fraud or
routing; they call the same library as the tests.

---

## CLI

Entry point: `python -m meshpaysim <command>`.

### `demo`

```powershell
python -m meshpaysim demo
python -m meshpaysim demo --seed 7
python -m meshpaysim demo --http
python -m meshpaysim demo --json
```

Runs the narrative demo: seal → relay chain with two online relays → bank settlement
→ signed receipt returned → duplicate absorbed → replay shown. `--http` puts the bank
behind a localhost HTTP server and uses `HttpBankClient`; `--json` prints the full
`DemoRun` as JSON instead of prose. Exit code 0 only if the payment was approved.

### `attack`

```powershell
python -m meshpaysim attack
python -m meshpaysim attack --json
```

Runs all ten scenarios as a table with attempts, observed bank outcomes, sender delta
and PASS/FAIL. Prints `10/10 attack scenarios passed.` and explains that a delta is
expected when a scenario includes one legitimate payment. Exit code 1 if any scenario
fails.

### `simulate`

```powershell
python -m meshpaysim simulate --trials 60
python -m meshpaysim simulate --trials 20 --out results --charts charts --quiet
python -m meshpaysim simulate --json
```

Runs relay and hop experiments, the attack suite, fraud evaluation and the demo, then
writes `results/` and `charts/`. Progress lines are printed unless `--quiet`.
`--json` prints `summary.json` to stdout. Exit code 1 if any attack fails.

Typical runtime: about 40 seconds at 60 trials on this machine (RSA key generation in
the attack suite dominates).

### `serve`

```powershell
python -m meshpaysim serve --host 127.0.0.1 --port 8080
```

Starts a standalone localhost mock bank with demo accounts and prints the endpoints.
Useful for exploring the HTTP API or pointing `HttpBankClient` at a long-lived bank.
Ctrl+C stops it.

### Implementation notes

* `argparse` with required subcommands and a `--version` flag.
* `_table` renders aligned plain-text tables without external dependencies.
* Commands return an integer exit code; `main` catches `KeyboardInterrupt` and returns
  130.
* `__main__.py` simply calls `main()`.

---

## Streamlit dashboard

Run:

```powershell
streamlit run dashboard.py
```

Six tabs, all backed by the same library.

### 1. Live mesh

* Form controls: relay count (2–14), fraction online, amount in rupees, random seed.
* "Send payment" calls `run_custom_demo`, which builds a chain, seals a packet, runs
  the mesh with `stop_on_success=False`, and replays the envelope.
* Shows: bank/mesh status badge, delivery ticks, total ticks, uploads, duplicates
  absorbed, receipt verification, risk score.
* Topology chart with the successful path highlighted in red.
* Delivery path, receipt path, sender/receiver balances, fraud flags and the bank's
  message.
* Replay result (`DUPLICATE`, with the original status).
* Expander: sender plaintext JSON versus relay-visible envelope (truncated wrapped
  key and ciphertext, visible hops/route, and explicit "not visible" amount/VPA).
* Expander: full event trace as a dataframe.

### 2. Payments

* Metrics: ledger transactions, settled rupees, packet IDs stored, nonces stored,
  submissions.
* Full ledger and audit log tables.
* Account balances with history counts.
* "Submit the captured envelope again" button — calls `bank.submit` directly and shows
  the duplicate result, proving idempotency interactively.
* Packet anatomy expander with plaintext and envelope sizes.

### 3. Attacks

* "Run all attacks" button with a spinner.
* Metrics: scenarios passed, total attempts, unintended money movement (sum of absolute
  supply deltas).
* Table: name, attempts, observed outcomes, sender delta, supply delta, PASS/FAIL.
* Horizontal outcome chart.
* Expander: what each attack proves.

Results are cached with `st.cache_data`, so re-rendering the page does not re-run the
suite.

### 4. Fraud

* Sliders for review and hard-block thresholds.
* Metrics: precision, recall, F1, AUC, fraud rate.
* Score histogram and precision/recall chart.
* Table of the highest-scoring transactions at the chosen threshold, including true
  label, amount, hops, velocity, new-receiver flag and flag codes.
* Expander listing every feature and its point range.

`cached_fraud(flag_threshold, block_threshold)` regenerates the synthetic dataset and
evaluation for the chosen thresholds and caches by argument tuple.

### 5. Experiments

* Sliders for trials per point and experiment seed.
* "Run experiments" runs reduced relay and hop sweeps in the browser.
* Success-vs-relays, success-vs-hops and latency charts.
* Expander with raw aggregate rows for both sweeps.

`cached_experiments(trials, seed)` caches by argument tuple.

### 6. About

* Plain-language explanation of actors, packet, exactly-once settlement, replay
  protection, fraud and receipts.
* Command cheat sheet.
* Honest limitations: not UPI, simulated radio, stolen phones, malicious relays,
  metadata, offline double-spend, in-memory idempotency.

### State and caching

* `st.session_state.demo_run` holds the current demo so all tabs share one run.
* `st.session_state.attacks` holds the last attack suite result.
* `st.session_state.last_manual_replay` holds the most recent manual replay.
* `st.session_state.exp_args` records the last experiment parameters.
* Expensive functions use `@st.cache_data(ttl=3600)`.

The dashboard was smoke-tested with Streamlit's `AppTest`: initial render, "Send
payment", "Run all attacks" and "Run experiments" all complete with no exceptions.

---

## How the interfaces integrate with the rest

| Layer | CLI | Dashboard |
| --- | --- | --- |
| Crypto / packets | via `run_demo`, `run_all_attacks` | via `run_custom_demo` |
| Bank | in-process or HTTP | in-process |
| Mesh | demo + experiments | live demo + experiments |
| Fraud | `simulate` summary | live threshold sliders |
| Charts | saved PNGs | returned figures rendered with `st.pyplot` |
| Results | JSON/CSV on disk | cached in session/cache |

## Limitations

* The dashboard is single-user and in-memory; refreshing creates a new demo.
* `st.cache_data` persists for an hour per parameter tuple, which is fine for a demo
  but not a real analytics service.
* The HTTP bank has no TLS, auth or rate limiting.
* CLI output formatting is intentionally simple; JSON is the machine interface.
