# 09 — Project summary, integration map, and limitations

## The one-paragraph version

MeshPay simulates an offline UPI-style payment. A sender with no connectivity signs a
payment with its device key, encrypts it to the bank, and gives the envelope to nearby
phones. Relays store and forward it until one online relay uploads it. The bank
decrypts, verifies the signature, enforces freshness and replay rules, reserves the
packet ID atomically, scores fraud, settles exactly once, and signs a receipt. The
project ships a CLI, a Streamlit dashboard, a ten-scenario attack suite, reproducible
experiments, seven charts, and 59 tests. It is a teaching/demo artifact — not real UPI
or a production payment system.

## End-to-end flow

```
1. Account setup (out of band)
   bank.create_account(sender, balance)
   bank.create_account(receiver, 0)
   sender_key = bank.register_new_device(sender)      # Ed25519 public key stored

2. Sender, offline
   payload  = PaymentPayload.create(sender, receiver, amount, ttl, created_at)
   envelope = seal_payment(payload, sender_key, bank.encryption_public_key)
              ├─ Ed25519(sender_key, prefix || canonical(payload))   # authenticity
              ├─ AES-256-GCM(inner JSON)                              # confidentiality + integrity
              └─ RSA-OAEP(bank_pub, AES key)                          # key transport

3. Mesh, untrusted relays
   sender → relay-01 → relay-02 → … → online relay
   each hop: hops_left -= 1, route += node_id, seen set prevents loops
   relays see ciphertext, size, timing, hops and route — not amount/VPAs

4. Bank, single source of truth
   decrypt → verify Ed25519 → reserve packet_id → TTL/skew → nonce → funds
   → fraud score → debit/credit → ledger row → RSA-PSS receipt

5. Return path
   receipt travels back along the reverse route; sender verifies RSA-PSS

6. Duplicates and replay
   same packet again            → DUPLICATE (stored result, no money moves)
   new packet ID, same nonce    → REPLAY
   stale packet                 → EXPIRED
```

## What was built, component by component

| Component | File(s) | Key property |
| --- | --- | --- |
| Crypto primitives | `crypto.py` | RSA-OAEP, AES-GCM, Ed25519, RSA-PSS with explicit failure types |
| Packet format | `packet.py` | Signed-inside-ciphertext envelope; strict validation; hop/age checks |
| Bank | `bank.py` | Ordered pipeline; atomic idempotency; nonce/TTL; fraud hook; receipts |
| Clients | `client.py` | One protocol, in-process and HTTP implementations |
| HTTP bank | `bank_http.py` | Threaded localhost server with health and key endpoints |
| Mesh | `mesh.py` | Epidemic store-and-forward; random and chain topologies; event trace |
| Attacks | `attacks.py` | Ten scenarios with money-supply invariants |
| Fraud | `fraud.py` | Explainable weighted rules; synthetic dataset; precision/recall/AUC |
| Charts | `charts.py` | Seven publication-style matplotlib figures |
| Demo | `demo.py` | Deterministic narrative demo, custom demo, HTTP demo |
| Experiments | `experiments.py` | Seeded sweeps, Wilson intervals, CSV/JSON/PNG output |
| CLI | `cli.py` | `demo`, `attack`, `simulate`, `serve` |
| Dashboard | `dashboard.py` | Six-tab Streamlit UI over the same library |
| Tests | `tests/` | 59 tests including a real 50-thread race |
| Docs | `README.md`, `reports/` | Architecture, threat model, per-component explanations |

## Integration map

```
config/util ──► crypto ──► packet ──► client ──► mesh ──► demo
                  │           │          │         │
                  │           └──► bank ◄─┘         │
                  │                 │               │
                  └──► attacks ◄────┘               │
                           │                        │
fraud ◄────────────────────┘                        │
  │                                                 │
  └──► experiments ◄── charts ◄── demo ◄────────────┘
            │
            ├──► CLI
            └──► dashboard
```

* `packet` depends on `crypto`; it never depends on the bank or mesh.
* `bank` depends on `packet`, `crypto`, `fraud`, `config`, `util`.
* `mesh` depends on a `BankClient` protocol, not on `BankServer` directly.
* `demo`, `attacks`, `experiments` compose the layers.
* `charts`, `cli`, `dashboard` are presentation only.

This dependency direction is why the same code works in tests, CLI, HTTP and
Streamlit without duplication.

## Design decisions worth defending

1. **Signature inside the ciphertext.** A relay cannot strip or swap it; GCM
   authentication protects the whole inner object. This closes the impersonation gap
   that encryption alone leaves open.
2. **Separate idempotency and nonce stores.** Delivery duplication and authorization
   reuse are different attacks. The packet ID handles the first; the nonce handles the
   second.
3. **Reservation before mutation.** The packet ID is written under the lock before any
   balance changes. This is what makes the 50-thread flood deterministic instead of
   probabilistic.
4. **Two bank keypairs.** Encryption and receipt signing are separated, so a leak or
   misuse of one does not automatically compromise the other.
5. **Integer paise.** No floating-point money anywhere.
6. **Untrusted mesh, trusted bank.** The mesh is deliberately dumb; all financial and
   security decisions live behind the bank's authenticated boundary.
7. **Explainable fraud.** Weighted rules with named reasons are auditable and
   appropriate for a teaching artifact; the evaluation pipeline is real even though
   the data is synthetic.
8. **Deterministic demos.** Fixed clock and seeded randomness make output reproducible,
   which matters for screenshots, tests and grading.

## Verified results

| Check | Result |
| --- | --- |
| Test suite | **59 passed** in ~48 s |
| Attack suite | **10/10 passed**, every scenario leaves supply unchanged |
| Duplicate flood | 1 `APPROVED`, 49 `DUPLICATE`, one debit |
| Demo | `APPROVED`, path through 4 relays, 2 uploads, 1 duplicate, receipt verified |
| HTTP demo | `APPROVED` over localhost HTTP |
| Fraud (synthetic, threshold 40) | precision 0.504, recall 0.620, F1 0.556, AUC 0.956 |
| Relay experiment | success rises with relay count; 0 relays and offline sender → 0% |
| Chain experiment | 1 hop ~33% at 40% online; 10 hops ~77%, with latency growing from ~2.0 to ~4.9 ticks |
| Artifacts | 7 PNG charts, `summary.json`, per-experiment JSON/CSV, demo/attack/fraud JSON |

## Honest limitations (read these before presenting)

### Not real payments

* Not UPI, NPCI, a bank, or a settlement network. No real money, compliance, KYC,
  dispute handling or regulatory concerns.

### Security gaps that remain

* **Offline double-spend is not solved.** Two independently valid packets created
  offline can both settle if the balance covers them. Velocity rules and exposure caps
  are mitigations, not a consensus protocol.
* **Stolen/compromised devices.** Whoever holds the unlocked app and Ed25519 key can
  sign payments. There is no biometric binding, revocation or secure element.
* **Malicious relays can drop packets.** Store-and-forward improves delivery; it does
  not guarantee it. There is no incentive, reputation or accountability layer.
* **Sybil and collusion.** An attacker can simulate many relays or selectively
  withhold traffic.
* **Metadata leakage.** Relays see envelope size, timing, hop count and route. Amount
  and VPAs are hidden, but traffic analysis is possible.
* **Key management.** Keys are generated in memory at startup. No HSM, rotation,
  recovery, or secure storage.
* **Durable idempotency.** The store is in memory and single-process. Production needs
  a durable, atomic, replicated store with a uniqueness constraint.
* **Clock trust.** TTL and skew checks assume a trustworthy bank clock.
* **HTTP transport.** Localhost only, no TLS, authentication, rate limiting or
  hardening.

### Modeling gaps

* Radio is a distance check plus a loss probability. No Bluetooth stack, interference,
  mobility, battery or congestion.
* Latency is in ticks, not seconds.
* Fraud data is synthetic and generated alongside the rules; metrics validate the
  pipeline, not real-world performance.
* Experiment sample sizes (30–60 per point) give wide confidence intervals.

## How to present it

1. Run `python -m meshpaysim demo` and walk through the five sections.
2. Run `python -m meshpaysim attack` and highlight the 50-thread flood.
3. Open the dashboard: send a payment, replay it, run attacks, move the fraud
   threshold.
4. Show `results/summary.json` and the seven charts.
5. State the limitations explicitly — especially offline double-spend, stolen devices
   and in-memory idempotency.

## Possible next steps

* Durable idempotency with SQLite/Postgres and a unique constraint.
* Per-device offline exposure limits and a reconciliation protocol for double-spend
  detection.
* Relay reputation/incentives and smarter routing (epidemic vs spray-and-wait).
* Real Bluetooth or Wi-Fi Direct transport on phones.
* Trained fraud model with explainability (e.g. gradient boosting + SHAP) compared
  against the rule baseline.
* Key rotation, revocation and secure-element integration.
* Load testing the HTTP bank and a multi-process/replicated bank design.
