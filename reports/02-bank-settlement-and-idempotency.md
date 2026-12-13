# 02 — Bank settlement and idempotency

**Files:** `meshpaysim/bank.py`, `meshpaysim/client.py`, `meshpaysim/bank_http.py`

## What it is

The mock bank is the **only** component that moves money. Relays are untrusted; the
bank performs every security-critical check after decrypting a packet:
authentication, freshness, replay protection, atomic deduplication, funds, fraud
scoring, settlement, ledger writing and receipt signing.

It is an in-memory service with a single `RLock`. That makes it easy to reason about
and lets tests create genuine races, while remaining a faithful stand-in for a
transactional database.

## Data held by the bank

| Store | Key | Purpose |
| --- | --- | --- |
| `_accounts` | VPA | Initial/current balance plus debit/credit history |
| `_devices` | VPA | Registered Ed25519 public key for the sender's phone |
| `_results` | packet ID | Stored terminal `BankResult` for idempotency |
| `_nonces` | nonce | Packet ID that first used this payment authorization |
| `_incidents` | VPA | Recent replay attempts (fraud signal) |
| `_ledger` | append-only | One row per settled transaction |
| `_audit` | append-only | One row per submission outcome, including duplicates |

Two RSA-2048 keypairs are generated at construction: one for OAEP encryption and a
separate one for PSS receipt signing. Separation limits the blast radius if one key is
misused.

## The settlement pipeline, in order

`BankServer.submit(envelope, observed_hops=0)`:

1. **Decrypt** — `open_payment` with the bank encryption private key.
   * `TamperDetected` → `TAMPERED`
   * `MalformedCrypto` → `MALFORMED`
2. **Authenticate the sender** — find the registered device key for
   `payload.sender_vpa`.
   * No account/device → `UNKNOWN_ACCOUNT`
   * Ed25519 verification fails → `BAD_SIGNATURE`
3. **Reserve atomically** — under the lock, check `_results[packet_id]`.
   * Found → return `DUPLICATE`, preserving `original_status`, and audit it.
   * Not found → store a `_PENDING` sentinel **before** any balance mutation.
4. **Run authenticated processing** (`_process_authenticated`):
   * Timestamp more than 60 s in the future → `INVALID`
   * Past `expires_at_ms` → `EXPIRED`
   * Nonce already in `_nonces` → record a replay incident, return `REPLAY`
   * Otherwise reserve the nonce immediately.
   * Missing sender or receiver account → `UNKNOWN_ACCOUNT`
   * Balance below amount → `INSUFFICIENT_FUNDS`
   * Build fraud features, score them.
     * Score ≥ block threshold → `BLOCKED_FRAUD` (no money moves)
     * Score ≥ flag threshold → `FLAGGED_APPROVED`
     * Else → `APPROVED`
5. **Settle** — debit sender, credit receiver, append matching history rows with a
   shared `ledger_id`, append one ledger row with amount, risk score/flags and hops.
6. **Sign a receipt** with RSA-PSS over the canonical unsigned receipt.
7. **Store the final result** in `_results` (replacing `_PENDING`) and append one
   audit row. If an unexpected exception occurs, the reservation is removed and a
   `BANK_ERROR` result is stored instead.

Rejections that happen before step 3 (tamper, malformed, bad signature, unknown
sender) are intentionally **not** associated with a packet ID in `_results`: there is
no trustworthy packet to remember. Everything from step 3 onward is remembered, so a
retry cannot change its mind.

### Why the reservation must precede settlement

Two uploads can arrive at the same instant from different online relays. If the bank
checked "have I seen this?" and then moved money in separate critical sections, both
could pass the check. Here the lookup and the `_PENDING` write happen under the same
lock, so exactly one caller proceeds. The 50-thread barrier test demonstrates this:
1 `APPROVED`, 49 `DUPLICATE`, one ledger row.

### Idempotency vs replay vs expiry

| Threat | Control | Key |
| --- | --- | --- |
| Same packet uploaded twice | Stored result → `DUPLICATE` | `packet_id` |
| Same authorization re-wrapped under a new packet ID | Nonce store → `REPLAY` | `nonce` |
| Old captured packet | TTL → `EXPIRED` | `expires_at_ms` |
| Clock abuse | Future skew limit → `INVALID` | `created_at_ms` |

The first is about **delivery duplication**; the second is about **authorization
reuse**. A real system needs both.

## Receipts

A `Receipt` contains `schema`, `receipt_id`, `packet_id`, `status`, `amount_paise`,
`sender_vpa`, `receiver_vpa`, `issued_at_ms`, and `bank_signature`. The signature is
RSA-PSS over `b"meshpaysim.receipt.v1|" + canonical(unsigned fields)`.

The bank's `verify_receipt` and both clients verify with the **signing** public key.
Forging or flipping a byte fails. Duplicates return the **original** receipt, so the
sender sees a consistent proof even if only the duplicate copy got through.

## Observability

* `stats()` → submissions, status counts, ledger transactions, settled paise,
  processed packet IDs, seen nonces, account count.
* `accounts_snapshot()` → balances and history counts.
* `ledger` and `audit` properties expose the journals for the dashboard and tests.
* `reset_state()` restores initial balances, clears histories, results, nonces,
  incidents, ledger and audit, while keeping accounts, device keys and bank keys.
  Experiments rely on this to isolate trials.

## Transports

* `InProcessBankClient` calls the bank directly; used by tests, experiments and the
  default demo.
* `BankHTTPServer` starts a threaded localhost HTTP server around the same bank:
  `GET /health`, `GET /v1/bank-key`, `GET /v1/bank-signing-key`, `GET /v1/stats`,
  `POST /v1/payments`.
* `HttpBankClient` fetches PEM public keys, submits envelopes and verifies receipts
  over HTTP. Malformed JSON returns HTTP 400 with a `MALFORMED` body; unknown routes
  return 404.

The mesh only depends on the `BankClient` protocol (`submit`, key getters, receipt
verification), so switching transport requires no routing changes. `demo --http`
proves this end to end.

## How it integrates

* **Packets** supply the decrypted payload and sender signature.
* **Fraud** is a pluggable `FraudEngine`; the bank only asks for a score and verdict.
* **Mesh** calls `client.submit(envelope, observed_hops=len(route))` and passes the
  result back for the receipt journey.
* **Dashboard** reads the ledger, audit log, balances and stats directly.
* **Experiments** reuse one bank and reset transaction state per trial.
* **Attacks** assert that balances and total supply are unchanged after rejection.

## Known limits

* In-memory state, single process, no persistence or replication.
* One global lock: correct, not scalable.
* No authentication, TLS or rate limiting on the HTTP transport.
* Clock is trusted; there is no distributed clock agreement.
* Fraud is a rule set, not a trained production model.
