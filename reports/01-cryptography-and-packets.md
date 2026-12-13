# 01 — Cryptography and packets

**Files:** `meshpaysim/crypto.py`, `meshpaysim/packet.py`, `meshpaysim/util.py`,
`meshpaysim/config.py`

## What it is

This layer turns a payment intention into an **opaque, authenticated envelope** that
strangers can carry without learning or changing anything inside it. It has three
jobs:

1. **Confidentiality** — relays must not see the sender, receiver, amount or memo.
2. **Integrity and authenticity** — no relay can alter the payment or pretend to be
   the sender.
3. **Safe parsing** — the bank only accepts well-typed, bounded fields.

## The crypto primitives

| Primitive | Used for | Why this choice |
| --- | --- | --- |
| RSA-2048 OAEP (SHA-256) | Wrapping a one-time AES key for the bank | The sender only needs the bank's public key; no shared secret |
| AES-256-GCM | Encrypting the signed payload | Fast authenticated encryption; any bit flip fails the tag |
| Ed25519 | Sender device signature | Small, fast, deterministic signatures; easy key registration |
| RSA-2048 PSS (SHA-256) | Bank receipt signature | Standard signature scheme for the settlement proof |

`crypto.py` exposes thin helpers (`generate_rsa_keypair`, `wrap_key`, `unwrap_key`,
`new_aes_key`, `new_gcm_iv`, `aes_gcm_encrypt`, `aes_gcm_decrypt`,
`generate_ed25519_keypair`, `sign_ed25519`, `verify_ed25519`, `sign_rsa_pss`,
`verify_rsa_pss`, PEM helpers) and two exception types: `TamperDetected` and
`MalformedCrypto`. Higher layers never touch cryptography primitives directly.

## Payload rules

`PaymentPayload` is a frozen dataclass with `packet_id`, `sender_vpa`,
`receiver_vpa`, `amount_paise`, `nonce`, `created_at_ms`, `expires_at_ms`, `memo`.
`validate()` enforces:

* `packet_id` is a real UUID.
* Both VPAs match `^[A-Za-z0-9][A-Za-z0-9._-]{1,63}@...$` and differ from each other.
* `amount_paise` is a real `int`, not `bool`, in `1 .. 1_000_000_000`.
* `nonce` is exactly 64 lowercase hex characters (256 bits).
* Timestamps are integers with `expires_at_ms > created_at_ms` and TTL ≤ 300 s.
* Memo is a string ≤ 128 chars with no NUL byte.

Money is integer **paise** everywhere; there is no float arithmetic in the money path.

## Envelope layout

```
SealedEnvelope
  version        protocol version (1)
  wrapped_key    base64 RSA-OAEP(bank_encryption_pub, AES key)
  iv             base64 96-bit GCM nonce
  ciphertext     base64 AES-256-GCM(inner JSON)
  created_at_ms  visible creation time for relay age checks
  hops_left      decremented by every relay
  route          tuple of relay IDs
```

Inside the ciphertext, in canonical JSON:

```json
{
  "schema": "meshpaysim.payment.v1",
  "payload": { "...": "PaymentPayload fields" },
  "signature": "base64 Ed25519 signature"
}
```

The signature covers `b"meshpaysim.payment.v1|" + canonical(payload)`. The prefix
prevents cross-protocol signature reuse. Because the signature is **inside** the
GCM ciphertext, a relay cannot strip it, swap it, or replay it under a different
payload without breaking decryption.

`canonical_json` sorts keys and uses compact separators, so both sides sign and
verify exactly the same bytes.

## Sealing and opening

`seal_payment(payload, sender_private_key, bank_public_key, max_hops=8)`:

1. Validate the payload.
2. Sign the prefixed canonical payload with Ed25519.
3. Build `{schema, payload, signature}` and canonicalize it.
4. Generate a fresh AES-256 key and 96-bit IV.
5. Encrypt with AES-GCM using AAD `b"meshpaysim.envelope.v1"`.
6. Wrap the AES key with RSA-OAEP.
7. Return the envelope with the hop budget.

`open_payment(envelope, bank_private_key)` reverses this, and `verify_sender_signature`
checks Ed25519 against the sender's registered device key. Every parse failure maps to
`MalformedCrypto`; every authentication failure maps to `TamperDetected`.

`SealedEnvelope.envelope_id` is a SHA-256 hash of version, wrapped key, IV and
ciphertext (with length prefixes). Relays use it to remember what they have seen
without needing to decrypt anything.

`with_hop(node_id)` decrements `hops_left`, appends the relay to `route`, and raises
if the budget is exhausted. `is_stale()` compares the envelope's visible creation time
against the protocol maximum age (300 s) and rejects future creation times beyond
60 s of skew. Relays cannot see the inner TTL, so this is deliberately conservative;
the bank performs the exact TTL check later.

## How it integrates

* **Mesh (`mesh.py`)** treats the envelope as opaque bytes plus routing metadata. It
  only calls `envelope_id`, `with_hop`, and `is_stale`.
* **Bank (`bank.py`)** calls `open_payment`, then looks up the sender's device key and
  calls `verify_sender_signature` *before* reading balances or reserving the packet ID.
* **Attacks (`attacks.py`)** reuse the same helpers to produce tampered ciphertexts,
  tampered wrapped keys, forged signatures and forged receipts.
* **Tests (`tests/test_crypto.py`, `tests/test_packet.py`)** cover round-trips,
  wrong-key rejection, tamper detection, bad schema, hop exhaustion and staleness.

## What this layer does not do

* It does not hide envelope **size**, **timing**, or **hop count**.
* It does not protect against a compromised sender device — whoever holds the Ed25519
  key can sign payments.
* It does not provide forward secrecy; there is one long-lived bank encryption key per
  process.
* Key storage here is in memory, not an HSM or secure element.
