# 04 — Attack suite

**File:** `meshpaysim/attacks.py` — run with `python -m meshpaysim attack`

## What it is

Ten runnable adversarial scenarios. Each one starts from a **fresh bank and fresh
accounts**, performs a specific attack, and checks two things:

1. The bank returned the expected rejection or absorbed the duplicate.
2. **Total money supply did not change** (`sender_delta + receiver_delta == 0`).

A scenario passes only when both hold. This prevents the suite from "passing" because
a rejection happened after money moved.

## The ten scenarios

| # | Scenario | Mechanic | Expected |
| --- | --- | --- | --- |
| 1 | **Exact replay** | Submit an approved envelope again | 1 `APPROVED`, 1 `DUPLICATE`, one debit |
| 2 | **Nonce reuse, new packet ID** | Copy the payload, mint a new UUID, keep the nonce | 1 `APPROVED`, 1 `REPLAY` |
| 3 | **Concurrent duplicate flood** | 50 threads wait on a `Barrier`, then submit the same envelope | exactly 1 `APPROVED`, 49 `DUPLICATE`, one ledger row |
| 4 | **Ciphertext tampering** | Flip one bit of the GCM ciphertext | `TAMPERED` |
| 5 | **Wrapped-key tampering** | Flip one bit of the RSA-OAEP wrapped key | `TAMPERED` |
| 6 | **Expired packet** | TTL 1 s, created 10 s ago | `EXPIRED` |
| 7 | **Future-dated packet** | Created 120 s in the future | `INVALID` |
| 8 | **Forged sender signature** | Encrypt with the bank's public key but sign with an attacker's Ed25519 key | `BAD_SIGNATURE` |
| 9 | **Unknown sender** | Claim `ghost@demo`, which has no registered device | `UNKNOWN_ACCOUNT` |
| 10 | **Forged bank receipt** | Settle legitimately, then flip a bit in the receipt signature | `RECEIPT_REJECTED` and the underlying payment remains valid |

## What each scenario proves

### 1. Exact replay — idempotency

The bank stores the terminal `BankResult` keyed by `packet_id`. The second submission
returns a `DUPLICATE` that wraps the original status and original receipt. Balances and
the ledger are untouched. This is the baseline property every payment rail needs when
retries are unavoidable.

### 2. Nonce reuse — replay protection is separate from idempotency

Minting a new packet ID defeats a naive packet-ID-only cache. The nonce store catches
it. This is why the bank keys deduplication and replay detection differently: one
identifies a *delivery*, the other a *payment authorization*.

### 3. Concurrent duplicate flood — atomicity under a race

This is the strongest test. All 50 threads are released simultaneously, so a
check-then-act implementation would let several through. The bank takes the lock,
looks up the packet ID, and writes a `_PENDING` sentinel **before** releasing it. Only
the first thread proceeds to settlement. The result is deterministic: one approval,
49 duplicates, one debit, one ledger row.

### 4–5. Tampering — authenticated encryption

Any modification to ciphertext or wrapped key fails before the bank reads financial
fields. GCM provides integrity for the payload; OAEP unwrap failure catches a corrupted
key. Both return `TAMPERED`, never a partial settlement.

### 6–7. Freshness — TTL and clock skew

Expiry bounds how long a captured packet is useful. The future-date check stops an
attacker from minting a packet that stays valid long after capture. Note the honest
gap: TTL alone would still allow replay *inside* the window, which is why the nonce
store exists.

### 8. Forged sender — authenticity is end-to-end

Anyone can encrypt to the bank's public key, so encryption alone proves nothing about
the sender. The Ed25519 signature inside the ciphertext is what binds the payment to a
registered device. The bank looks up the victim's registered public key and rejects the
attacker's signature. This is the gap that was explicitly closed by adding sender
signatures.

### 9. Unknown sender — account binding

A VPA with no registered device cannot pay. This also prevents the bank from crediting
an attacker-chosen identity and keeps the device-key registry authoritative.

### 10. Forged receipt — non-repudiation

The legitimate payment is approved, then the receipt signature is altered. RSA-PSS
verification fails. The attack check reports `RECEIPT_REJECTED` rather than the
underlying `APPROVED`, so the chart is not misleading: the *payment* succeeded, the
*forged proof* did not.

## Actual output

```
Exact replay                     1 APPROVED, 1 DUPLICATE              PASS
Nonce reuse with a new packet ID 1 APPROVED, 1 REPLAY                 PASS
Concurrent duplicate flood       1 APPROVED, 49 DUPLICATE             PASS
Ciphertext tampering             TAMPERED                             PASS
Wrapped-key tampering            TAMPERED                             PASS
Expired packet                   EXPIRED                              PASS
Future-dated packet              INVALID                              PASS
Forged sender signature          BAD_SIGNATURE                        PASS
Unknown sender                   UNKNOWN_ACCOUNT                      PASS
Forged bank receipt              RECEIPT_REJECTED                     PASS
```

**10/10 pass.** Every scenario leaves `total_supply_delta_paise == 0`.

## How it integrates

* Uses the same **packet sealing** and **bank** code as production paths — no test-only
  bypasses.
* Each scenario builds `AttackScenario.fresh()`, which generates new RSA keys, so runs
  are isolated (and take a few seconds each).
* Results serialize through `AttackCheck.to_dict()` into `results/attacks.json` and the
  dashboard's Attacks tab.
* `charts.plot_attack_outcomes` renders blocked/absorbed attempts versus legitimate
  approvals.
* `tests/test_attacks.py` re-runs the suite and asserts specific outcomes and
  invariants, so regressions fail CI.

## What it does not prove

* It does not test a **compromised sender device** (the attacker has the real key).
* It does not test **offline double-spend** with two independently valid packets; both
  can settle if the balance covers them.
* It does not test **denial of service**, Sybil relays, traffic analysis, or key
  management failures.
* The flood is 50 threads in one process; a distributed bank needs durable atomicity.
