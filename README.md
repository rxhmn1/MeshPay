# MeshPay

An offline, UPI-style payment **simulation**. A sender with no internet connection
signs and encrypts a payment, hands it to nearby phones, and the packet is relayed
hop by hop until one online relay uploads it to a mock bank. The bank settles the
payment **exactly once**, signs a receipt, and returns it along the mesh.

> **This is a simulation, not UPI.** It does not talk to NPCI, a real bank, or any
> payment network. No real money exists here. Read the
> [threat model and limitations](#threat-model-and-honest-limitations) before
> drawing conclusions.

---

## What is in the box

| Area | What it does |
| --- | --- |
| Cryptography | RSA-OAEP key wrapping, AES-256-GCM payload encryption, Ed25519 sender signatures, RSA-PSS receipt signatures |
| Packet format | Validated integer-paise payload, TTL, unique packet ID, 256-bit nonce, hop limit, route metadata |
| Mock bank | Atomic idempotency, replay/nonce protection, TTL checks, fraud hook, ledger journal, signed receipts |
| Mesh | Store-and-forward epidemic routing over random or chain topologies, link loss, upload probability, duplicate absorption |
| Attacks | Ten adversarial scenarios, including a 50-thread duplicate flood |
| Fraud | Explainable weighted rules plus a labelled synthetic dataset and precision/recall/AUC evaluation |
| Experiments | Success-rate, latency, attack and fraud charts written as PNG + CSV/JSON |
| Interfaces | CLI (`python -m meshpaysim ...`) and a Streamlit dashboard (`streamlit run dashboard.py`) |
| Tests | 59 pytest tests, including concurrency, tampering, forgery, HTTP and mesh delivery |

---

## Documentation

`reports/` contains component-by-component explanations, each with **what it is, how
it works, and how it integrates**:

`01` crypto and packets · `02` bank and idempotency · `03` mesh and demo ·
`04` attacks · `05` fraud · `06` experiments and charts · `07` dashboard and CLI ·
`08` testing · `09` project summary and limitations. Start at
[`reports/README.md`](reports/README.md).

---

## Quick start (Windows PowerShell)

```powershell
# from the project root
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# narrative demo (in-process bank)
.\.venv\Scripts\python.exe -m meshpaysim demo

# same demo, but the bank is a real localhost HTTP server
.\.venv\Scripts\python.exe -m meshpaysim demo --http

# all ten attack scenarios
.\.venv\Scripts\python.exe -m meshpaysim attack

# experiments -> results/ and charts/
.\.venv\Scripts\python.exe -m meshpaysim simulate --trials 60

# Streamlit dashboard
.\.venv\Scripts\streamlit.exe run dashboard.py

# tests
.\.venv\Scripts\python.exe -m pytest -q
```

All commands are deterministic where it matters: the demo uses a fixed simulated
clock and seeded mesh randomness, and experiments derive every trial seed from the
run seed.

---

## The story the demo tells

`python -m meshpaysim demo` builds a line of eight relay phones. Only `relay-04`
and `relay-07` currently have internet. The sender is offline.

1. Asha (sender) creates a Rs 250 payment to Ravi.
2. The payload is signed with Asha's device key, encrypted with a one-time AES key,
   and that AES key is wrapped with the bank's RSA public key.
3. The envelope travels `sender → relay-01 → relay-02 → relay-03 → relay-04`.
4. `relay-04` uploads it. The bank verifies, applies fraud rules, moves money, and
   signs a receipt.
5. The receipt is carried back along the reverse path and verified by the sender.
6. Because the demo keeps forwarding after the first success, `relay-07` also
   uploads the same packet. The bank returns `DUPLICATE`; the ledger still has one
   transaction and the balances moved once.
7. Submitting the captured envelope again also returns `DUPLICATE`.

The printed narration shows the relay-visible envelope (opaque ciphertext, hop
budget and route) next to the sender's plaintext, which makes the privacy boundary
concrete.

---

## Architecture

```
 sender (offline)                relay phones                     mock bank
┌────────────────┐    BLE-ish   ┌──────────────────────────┐     ┌──────────────────────────┐
│ sign payload   │ ───────────► │ store-and-forward queue  │ ──► │ decrypt (RSA-OAEP + GCM) │
│ encrypt to bank│              │ dedupe by envelope hash  │     │ verify Ed25519 signature │
│ hop limit / TTL│ ◄─────────── │ carry receipt backwards  │ ◄── │ idempotency + nonce + TTL│
└────────────────┘   receipt    └──────────────────────────┘     │ fraud → ledger → receipt │
                                                                 └──────────────────────────┘
```

* **Transport is simulated in one process.** A "link" is a method call between
  `Node` objects; there is no Bluetooth or radio model beyond range and loss.
* **Optional real socket.** `BankHTTPServer` exposes the same bank over localhost
  HTTP (`/health`, `/v1/bank-key`, `/v1/bank-signing-key`, `/v1/payments`), and
  `HttpBankClient` talks to it. This proves the bank logic is transport-agnostic;
  it is still localhost, not a production service.
* **The sender only needs the bank's public keys.** The AES key is generated per
  packet and wrapped for the bank, so relays never see the plaintext.

---

## Packet and cryptography

### Payload (signed plaintext)

| Field | Meaning |
| --- | --- |
| `packet_id` | UUID; the idempotency key |
| `sender_vpa`, `receiver_vpa` | Demo VPAs such as `asha@demo` |
| `amount_paise` | Integer paise, `1 .. 1_000_000_000` |
| `nonce` | 64 lowercase hex chars, unique per payment |
| `created_at_ms`, `expires_at_ms` | TTL window, at most 300 s |
| `memo` | Optional, max 128 chars |

Validation rejects booleans masquerading as integers, invalid VPAs, equal sender and
receiver, bad UUIDs/nonces, oversized TTLs, future skew beyond 60 s on the bank side,
and stale envelopes on relay side.

### Envelope (what a relay carries)

```
wrapped_key = RSA-OAEP(bank_encryption_pub, AES-256 key)
iv          = 96-bit GCM nonce
ciphertext  = AES-256-GCM(key, iv, canonical_json({
                  "schema": "meshpaysim.payment.v1",
                  "payload": {...},
                  "signature": Ed25519(sender_device_key, prefix || payload)
              }), aad="meshpaysim.envelope.v1")
hops_left   = decremented by every relay
route       = relay IDs appended by every relay
```

**Why the sender signature is inside the ciphertext.** If it were outside, a relay
could strip or swap it. Inside, any change breaks GCM authentication, and the bank
verifies the Ed25519 signature *after* decryption and *before* any state change.
The device public key is registered with the bank out of band (`register_new_device`);
a packet signed by any other key gets `BAD_SIGNATURE`.

The envelope's `created_at_ms`, `hops_left` and `route` are visible metadata. The
bank never trusts them for security decisions, and the fraud engine treats hop count
only as a weak signal.

---

## Bank settlement pipeline

`BankServer.submit()` is deliberately boring and ordered:

1. **Decrypt** — RSA-OAEP unwrap + AES-GCM open. Failure → `TAMPERED`/`MALFORMED`.
2. **Authenticate** — look up the sender's registered device key, verify Ed25519.
   Missing account → `UNKNOWN_ACCOUNT`; wrong key → `BAD_SIGNATURE`.
3. **Reserve the packet ID** under one lock, *before* touching balances. A second
   copy finds the stored result and returns `DUPLICATE` with the original status.
4. **Validate time** — future-dated beyond skew → `INVALID`; expired → `EXPIRED`.
5. **Check the nonce store** — reuse → `REPLAY` (even if the packet ID changed),
   and a replay incident is recorded for the fraud engine.
6. **Check accounts and funds** — `UNKNOWN_ACCOUNT` / `INSUFFICIENT_FUNDS`.
7. **Score fraud** — blocked → `BLOCKED_FRAUD`; at/above review threshold →
   `FLAGGED_APPROVED`; otherwise `APPROVED`.
8. **Move money and write the ledger** under the same lock, then sign an RSA-PSS
   receipt over the canonical result.

Every terminal outcome is stored against its packet ID, so retries never "heal" into
a second charge. The `INSUFFICIENT_FUNDS` test deliberately tops up the account and
retries: the retry is still `DUPLICATE`.

The bank also exposes accounts, balances, history, an audit log, ledger rows, and
aggregate stats. `reset_state()` restores initial balances and clears transaction
state between experiment trials while keeping key material.

### Idempotency and replay are different problems

* **Idempotency** stops the *same packet* from being charged twice: keyed by
  `packet_id`, implemented with a lock-protected reservation.
* **Replay protection** stops a *reused payment authorization*: keyed by the random
  `nonce`. An attacker who copies the payload into a new packet ID still hits the
  nonce store.
* **TTL** bounds how long a captured packet remains useful and keeps offline
  store-and-forward from delivering ancient payments.

---

## Mesh model

* Nodes are `sender`, `receiver`, or `relay`. Relays have an `online` flag.
* Each relay keeps a `seen` set of envelope content hashes to suppress loops.
* A relay forwards to neighbours in radio range, subject to `hops_left` and to
  `link_loss`; online relays upload with probability `upload_prob`.
* `stop_on_success=True` returns after the first approval. The demo sets it to
  `False` to show duplicate absorption.
* Topologies: `random_topology` (uniform placement in a rectangle) and
  `chain_topology` (a literal line of phones, used by the demo and hop experiments).
* The run result records the delivery path, uploads, duplicates, delivery/total ticks,
  bank result, receipt path, and whether the receipt verified.

Latency is measured in **ticks** (rounds of forwarding), not seconds. It is a
relative measure of how many store-and-forward steps were needed.

---

## Attacks

`python -m meshpaysim attack` runs each scenario against a fresh bank and checks
both the bank outcome and that the total money supply is unchanged.

| # | Scenario | Attempts | Observed |
| --- | --- | --- | --- |
| 1 | Exact replay | 2 | 1 `APPROVED`, 1 `DUPLICATE` |
| 2 | Nonce reuse with a new packet ID | 2 | 1 `APPROVED`, 1 `REPLAY` |
| 3 | Concurrent duplicate flood | 50 | 1 `APPROVED`, 49 `DUPLICATE` |
| 4 | Ciphertext tampering | 1 | `TAMPERED` |
| 5 | Wrapped-key tampering | 1 | `TAMPERED` |
| 6 | Expired packet | 1 | `EXPIRED` |
| 7 | Future-dated packet | 1 | `INVALID` |
| 8 | Forged sender signature | 1 | `BAD_SIGNATURE` |
| 9 | Unknown sender | 1 | `UNKNOWN_ACCOUNT` |
| 10 | Forged bank receipt | 1 | `RECEIPT_REJECTED` |

The flood uses a `threading.Barrier` so all 50 submissions really race. Exactly one
wins the reservation; the other 49 receive the stored result. The forged-receipt
case settles one legitimate payment first, then shows that a modified RSA-PSS
signature fails verification.

Result: **10/10 scenarios pass**, and every scenario leaves the money supply
unchanged.

---

## Fraud detection

The engine is **explainable rules, not a black box**. Each feature adds points and
produces a human-readable reason:

| Signal | Points (roughly) |
| --- | --- |
| Amount outlier vs sender history | up to 35 |
| Absolute large amount | 10–20 |
| First payment to receiver | 10 |
| Velocity (3+/5+ payments in 60 s) | 15–30 |
| Unusual hour (00:00–05:59) | 10 |
| Round amount ≥ Rs 1,000 | 5 |
| Long relay chain (4+/6+ hops) | 8–15 |
| Receiver fan-in | 15–25 |
| Repeated identical amount | 10 |
| Recent replay incidents | 10–20 |
| New account (<2 prior payments) | 5 |

Scores are capped at 100. `flag_threshold=40` sends a payment to review as
`FLAGGED_APPROVED`; `block_threshold=80` returns `BLOCKED_FRAUD` without moving
money. Accounts and history only change on settlement, so scoring is deterministic
for a given state.

**Synthetic evaluation.** `synthetic_dataset(n_legit=2000, n_fraud=100, seed=2026)`
produces 2,100 labelled transactions (4.76% fraud). On that dataset, at threshold 40:

| Metric | Value |
| --- | --- |
| Precision | 0.504 |
| Recall | 0.620 |
| F1 | 0.556 |
| AUC | 0.956 |

Interpretation: the rules rank fraud well (AUC 0.956) but the default review
threshold trades precision for recall. Raising the threshold to 45 improves precision
to about 0.62 while lowering recall; the sweep in `results/fraud_eval.json` lets you
choose the operating point. These numbers are from a **synthetic generator written
alongside the rules**, so they demonstrate the evaluation pipeline, not real-world
fraud performance.

---

## Experiments and results

`python -m meshpaysim simulate --trials 60` writes:

```
results/
  summary.json
  success_vs_relays.json / .csv
  success_vs_hops.json / .csv
  attacks.json
  fraud_eval.json
  demo_run.json
charts/
  success_vs_relays.png
  success_vs_hops.png
  latency_vs_relays.png
  attack_outcomes.png
  fraud_scores.png
  precision_recall.png
  mesh_topology.png
```

Design notes:

* One bank and one sender key are reused; `reset_state()` between trials keeps the
  runs comparable.
* Random-topology trials use 8% link loss and 90% upload probability.
* Chain trials use 12% link loss and sweep hop count with 20/40/70% of relays online.
* Success-rate error bars are 95% Wilson intervals.
* Latency is reported as mean and p95 total ticks for successful runs only.

Representative numbers from a 60-trial run (seed 2026, 30% online, random topology):

* 6 relays: ~2.7 mean total ticks, p95 ~4.4
* 18 relays: ~3.6 mean total ticks, p95 8.0
* The success curve rises steeply with the number of relays; with zero relays and an
  offline sender, success is 0%.
* On the chain topology at 40% online, 1 hop succeeds ~33% of the time; 10 hops
  reach ~77%, because more phones mean more chances that one is online. The cost is
  latency: mean total ticks grow from 2.0 to ~4.9.

Numbers move slightly with different trial seeds; that is why the charts include
intervals.

---

## Dashboard

`streamlit run dashboard.py` opens six tabs:

1. **Live mesh** — adjust relays, online fraction, amount and seed, then send. Shows
   the animated-style static topology with the delivery path highlighted, delivery
   metrics, balances, fraud flags, replay result, sender plaintext vs relay-visible
   envelope, and the event trace.
2. **Payments** — ledger, audit log, balances, stats, and a button that replays the
   captured envelope to demonstrate `DUPLICATE`.
3. **Attacks** — runs the full suite on demand and charts observed outcomes.
4. **Fraud** — adjustable review/block thresholds, live precision/recall/F1/AUC,
   score histogram, precision-recall curve, and the highest-scoring transactions.
5. **Experiments** — run reduced experiments in the browser with configurable trials
   and seed; shows success and latency charts plus raw aggregates.
6. **About** — architecture summary, commands, and limitations.

The dashboard is a thin layer over the same library: it never re-implements crypto
or settlement. Expensive results are cached with `st.cache_data`.

---

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

59 tests, roughly 50 seconds (RSA key generation dominates). Coverage includes:

* Crypto round-trips, wrong-key rejection, GCM tamper detection, Ed25519 and RSA-PSS.
* Payload validation (types, VPAs, amounts, TTL limits, memo limits).
* Envelope sealing/opening, wrong bank key, ciphertext tamper, hop limit, staleness.
* Bank approval, insufficient funds, unknown accounts, expiry, future dating, nonce
  reuse, forged sender signature, flagged/blocked fraud, receipt forgery, state reset.
* A 50-thread barrier race that must produce exactly 1 `APPROVED` + 49 `DUPLICATE`.
* Twenty concurrent distinct packets that must all settle.
* Mesh multi-hop delivery, duplicate absorption, no-route, hop limits, online sender,
  random topology, graph metadata.
* All ten attack scenarios and money-supply invariants.
* Fraud rule explanations, threshold validation, dataset determinism and metric floors.
* Localhost HTTP bank: payment, duplicate, health endpoint, malformed JSON, 404.
* CLI demo JSON in-process and over HTTP.

The tests use a fixed clock so TTL and `unusual_hour` behavior is reproducible.

---

## Threat model and honest limitations

### What the simulation does defend against

* **Relay tampering** — GCM authentication fails; `TAMPERED`.
* **Relay swapping the sender** — Ed25519 signature fails; `BAD_SIGNATURE`.
* **Wrong bank / stolen envelope** — RSA-OAEP unwrap fails.
* **Replay of a captured envelope** — idempotency returns `DUPLICATE`; unchanged ledger.
* **Reuse of a payment authorization under a new packet ID** — nonce store returns `REPLAY`.
* **Concurrent duplicate uploads** — one atomic reservation, one debit.
* **Stale packets** — TTL enforced at the bank; relays use the protocol maximum.
* **Receipt forgery** — RSA-PSS verification fails.

### What it does **not** solve

* **It is not UPI/NPCI.** No real protocol, app, bank, settlement, or compliance.
* **Offline double-spend is not fully solved.** Two different packets created while
  offline can both clear later if the balance covers both. Transaction velocity,
  device exposure caps, and fraud rules are mitigations, not a consensus protocol.
* **Stolen or compromised phones.** A thief with the unlocked app and device key can
  sign payments. Device binding, biometrics, and revocation are out of scope.
* **Malicious relays can drop packets.** Store-and-forward improves delivery but
  cannot guarantee it; there is no incentive or reputation layer.
* **Sybil identities and colluding relays.** Nothing prevents an attacker from
  simulating many relays or selectively withholding traffic.
* **Metadata and privacy.** Relays see envelope size, timing, hop count and route.
  They do not see the amount or VPAs, but traffic analysis is still possible.
* **Key management.** Keys live in process memory; there is no HSM, secure element,
  rotation, or recovery. The bank's private keys are generated at startup.
* **Durable idempotency.** The store is in memory. A production bank needs a durable,
  atomic, replicated store (e.g. a transactional database with a unique constraint).
* **Wireless realism.** Links are method calls with range and loss probabilities; no
  Bluetooth stack, interference, battery, or mobility model.
* **The HTTP bank is localhost only.** No TLS, authentication, rate limiting, or
  hardening. It exists to show transport independence.
* **Fraud metrics are synthetic.** The dataset is generated by rules written next to
  the detector; real fraud is adversarial and distribution-shifted.
* **No real money or regulatory concerns.** Obviously.

---

## Repository layout

```
meshpaysim/
  config.py        constants, statuses, limits
  util.py          canonical JSON, base64, clock, hashing
  crypto.py        RSA-OAEP, AES-GCM, Ed25519, RSA-PSS
  packet.py        PaymentPayload, SealedEnvelope, seal/open/verify
  bank.py          settlement, idempotency, nonce/TTL, fraud hook, receipts
  client.py        in-process and HTTP bank clients
  bank_http.py     localhost HTTP bank
  mesh.py          nodes, routing, topologies, run results
  attacks.py       ten attack scenarios
  fraud.py         features, rules, synthetic dataset, evaluation
  charts.py        matplotlib chart builders
  demo.py          narrative demo, custom demo, HTTP demo
  experiments.py   experiment runners, CSV/JSON writers
  cli.py           argparse CLI
dashboard.py       Streamlit UI
tests/             pytest suite
results/           generated JSON/CSV
charts/            generated PNGs
reports/           component-by-component explanations
```

---

## Why this design is defensible

The security properties come from placing each check at the right layer:

* Confidentiality and integrity are **end-to-end** (sender to bank), not per-hop.
* Authenticity is **end-to-end** (Ed25519 inside the ciphertext), so relays cannot
  impersonate the sender.
* Exactly-once settlement is a **bank-side atomicity** problem, solved with a
  lock-protected reservation, not with trust in the mesh.
* Freshness is **two-sided**: TTL at the bank and a conservative maximum-age check at
  relays that cannot see the inner TTL.
* Fraud is **explainable and post-authentication**, so a forged packet never reaches
  the scoring stage.

That separation is the main lesson of the project: the mesh is untrusted and dumb,
and the bank is the only place where money moves.
