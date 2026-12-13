# 08 — Testing and verification

**Directory:** `tests/` — run with `python -m pytest -q`

## What it is

A 59-test suite that exercises every security and correctness claim in the project.
The tests run against the real library — no mocks of the bank or crypto — and use a
fixed clock so time-dependent behaviour is reproducible.

## Test inventory

| File | Tests | Focus |
| --- | --- | --- |
| `test_crypto.py` | 5 | OAEP round-trip and wrong key, GCM round-trip and tamper, Ed25519, RSA-PSS |
| `test_packet.py` | 17 | Payload round-trip, invalid fields, VPA/amount/TTL/memo bounds, sealing/opening, wrong key, ciphertext tamper, hop limit, staleness, schema rejection |
| `test_bank.py` | 14 | Approval and balances, receipts, duplicate, insufficient funds, expiry, future dating, nonce reuse, unknown accounts, forged signature, tamper, flagged/blocked fraud, receipt forgery, reset |
| `test_idempotency.py` | 2 | 50-thread duplicate race; 20 concurrent distinct packets |
| `test_attacks.py` | 3 | All ten scenarios pass; replay/flood invariants; tamper/forgery leave money untouched |
| `test_mesh.py` | 8 | Multi-hop delivery, duplicates, no route, hop limit, first-hop upload, stop-on-success, online sender, random topology and graph metadata |
| `test_fraud.py` | 5 | Explainable flags, clean low score, threshold validation, dataset metrics and reproducibility |
| `test_http.py` | 3 | HTTP approval + duplicate + health, malformed JSON, 404 |
| `test_cli.py` | 2 | `demo --json` and `demo --http --json` output and exit codes |

Result: **59 passed in about 48 seconds.** Most of the time is RSA-2048 key
generation (the attack suite creates a fresh bank per scenario); the logic itself is
fast.

## The most important test: the 50-thread race

```python
workers = 50
barrier = threading.Barrier(workers)

def deliver(_):
    barrier.wait(timeout=10)
    return bank.submit(envelope)

with ThreadPoolExecutor(max_workers=workers) as pool:
    results = list(pool.map(deliver, range(workers)))

assert statuses.count(Status.APPROVED) == 1
assert statuses.count(Status.DUPLICATE) == workers - 1
assert bank.balance("asha@demo") == 1_000_000 - 50_000
assert bank.balance("ravi@demo") == 50_000
assert len(bank.ledger) == 1
```

The barrier matters: without it, threads often finish sequentially and the race is
not exercised. With it, all 50 submissions hit the bank together. The test proves the
packet-ID reservation and balance mutation are atomic, not just "usually fine".

A second test fires **20 different** packets concurrently and requires all 20 to
settle. This guards against an over-broad lock that accidentally rejects valid
distinct payments.

## What the other tests pin down

### Crypto and packets

* RSA-OAEP unwrap with the wrong private key raises `TamperDetected`.
* GCM ciphertext bit-flips and AAD mismatches raise `TamperDetected`.
* Ed25519 and RSA-PSS reject wrong messages and wrong keys.
* Payload validation rejects `True` as an amount, zero/negative amounts, TTL 0 or
  301 s, oversized memos, malformed VPAs, and sender == receiver.
* `seal_payment` → `open_payment` round-trips; a different bank key cannot open.
* Tampering one ciphertext byte fails authenticated decryption.
* `with_hop` decrements hops, appends the route, keeps `envelope_id` stable, and
  raises when hops are exhausted.
* `is_stale` rejects old and future-dated envelopes relative to a given clock.
* A bad envelope version is rejected.

### Bank

* Approved payment moves exactly the amount and produces a verifiable receipt.
* Duplicate returns the stored result and the **same receipt ID**, with no second debit.
* Insufficient funds leaves both balances unchanged and still consumes the packet ID:
  after a top-up, a retry is `DUPLICATE`, not `APPROVED`.
* Expired and future-dated packets are rejected.
* Reusing a nonce under a new packet ID returns `REPLAY`.
* Unknown receiver and unknown sender are rejected.
* A packet signed by an unregistered key returns `BAD_SIGNATURE`.
* Tampered ciphertext returns `TAMPERED`.
* With a custom fraud engine, low thresholds produce `FLAGGED_APPROVED` and
  `BLOCKED_FRAUD`; blocked payments do not move money.
* A flipped receipt signature fails verification.
* `reset_state()` restores balances and clears ledger, audit, packet IDs and nonces.

### Mesh

* A 4-relay chain with relays 2 and 4 online delivers in exactly 2 ticks, path
  `sender → relay-01 → relay-02`, 2 uploads, 1 duplicate, receipt verified.
* No online relay → `NO_ROUTE`, zero uploads, empty ledger.
* A hop-limited envelope cannot reach a relay three hops away.
* The first relay can upload before the hop limit.
* `stop_on_success=True` returns after one upload.
* An online sender settles at tick 0 with path `(sender,)`.
* A dense random topology of 40 relays delivers and verifies the receipt; the graph
  has 42 nodes and edges.
* Graph nodes carry the right `kind`.

### Fraud

* An obviously risky profile scores 100, blocks, bands `high`, and includes
  `amount_outlier` and `high_velocity`, with a readable explanation.
* A clean profile scores 0 and is not blocked.
* Invalid thresholds raise `ValueError`.
* The synthetic dataset has 2,100 rows, 100 positives, the expected fraud rate, AUC
  > 0.85, precision/recall > 0.40, F1 > 0.45, a long sweep, and recall 1.0 at
  threshold 0.
* Dataset generation is reproducible for the same seed.

### HTTP and CLI

* HTTP bank approves a payment, returns `hops_observed`, absorbs the duplicate, and
  `/health` reports one ledger transaction.
* Malformed JSON returns HTTP 400 with a `MALFORMED` body.
* Unknown routes return 404.
* `demo --json` prints parseable JSON with `approved`, uploads, verified receipt and a
  `DUPLICATE` replay.
* `demo --http --json` reports an `http (...)` transport and approval.

## Fixtures

`tests/conftest.py` provides:

* `fixed_now` — 2026-12-12 14:00 UTC in milliseconds.
* `bank` — a `BankServer` with that clock.
* `funded_bank` — accounts and a registered sender device; returns `(bank, key)`.
* `client` — an `InProcessBankClient`.
* `make_packet(...)` — creates and seals a payment with sensible defaults.

The fixed clock is why TTL tests and the demo's `unusual_hour` flag are stable.

## Reproducing

```powershell
# everything
.\.venv\Scripts\python.exe -m pytest -q

# one area
.\.venv\Scripts\python.exe -m pytest tests\test_idempotency.py -q
.\.venv\Scripts\python.exe -m pytest tests\test_attacks.py -q

# with verbose names
.\.venv\Scripts\python.exe -m pytest -v
```

Expected: `59 passed`.

## What is not covered

* Real Bluetooth/radio behaviour, mobility, battery or interference.
* Durable/crash-safe idempotency (the store is in memory).
* Distributed bank replication or consensus.
* Key rotation, revocation, secure element or HSM behaviour.
* OS-level network failures beyond simulated drops.
* Load/performance testing beyond the 50-thread race.
* Real fraud data or model drift.
