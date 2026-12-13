# 03 — Mesh network and demo

**Files:** `meshpaysim/mesh.py`, `meshpaysim/demo.py`

## What it is

The mesh is a **discrete-time store-and-forward network**. A tick is one chance for
every node holding a packet to upload it (if online) and to hand copies to neighbours
in radio range. There is no Bluetooth stack and no real radio; a link is a method call
guarded by distance and a random loss draw.

The model exists to create the interesting conditions of an offline payment:

* the sender has no internet,
* the payment must pass through several untrusted phones,
* some phones are online and some are not,
* flooding creates duplicate uploads that the bank must absorb.

## Nodes and links

`Node` holds `node_id`, `x`, `y`, `online`, `radio_range`, `kind`
(`sender` / `receiver` / `relay`) and a per-run `seen` set.

At construction, `MeshNetwork` precomputes neighbours: two nodes are linked when each
is within the other's `radio_range`. `graph()` returns nodes and deduplicated edges for
visualisation. Duplicate node IDs and out-of-range probabilities are rejected.

Networks are built by:

* `random_topology(num_relays, ...)` — sender on the left, receiver on the right,
  relays uniformly scattered in a rectangle and marked online with probability
  `online_fraction`.
* `chain_topology(num_relays, ...)` — a literal line of relays, used by the demo and
  the hop-depth experiment.

Both accept `link_loss`, `upload_prob` and a `clock`. The clock matters because relays
run `envelope.is_stale(at_ms=clock())`; passing a fixed clock makes demos and tests
reproducible.

## One run, step by step

`MeshNetwork.run(sender_id, envelope, receiver_id=..., max_ticks=40)`:

1. Seed each node's `seen` set with the envelope content hash.
2. If the sender itself is online (baseline case only), attempt an upload at tick 0.
3. Broadcast from the sender to neighbours at tick 0, decrementing `hops_left` and
   appending the current node to `route` for non-origin broadcasts.
4. For each tick:
   * Collect nodes with a non-empty inbox.
   * **Upload phase** — every online holder independently tries once, with
     probability `upload_prob`. The bank call receives
     `observed_hops = len(route) + 1` (or 0 for the sender). Multiple simultaneous
     uploads are intentional.
   * Stop early if `stop_on_success` and an upload was approved.
   * **Forward phase** — every holder with hops left broadcasts to neighbours in
     range, subject to `link_loss` and the `seen` set. Exhausted packets may still be
     uploaded but cannot move further.
5. Compute the successful path from `route`, reverse it for the receipt path, and
   verify the returned receipt through the client.

Events are recorded with a tick and type: `forward`, `upload`, `approved`, `drop`,
`upload_error`. These power the demo narration and the dashboard's event table.

## Run result

`MeshRunResult` contains:

| Field | Meaning |
| --- | --- |
| `status` | Bank status of the first approval, last upload status, or `NO_ROUTE` |
| `approved` | A successful settlement occurred |
| `delivery_ticks` | Tick at which the first approval happened |
| `total_ticks` | Delivery ticks + receipt ticks |
| `uploads` / `duplicates` | Upload attempts and how many the bank called duplicates |
| `forwardings` | Successful relay-to-relay handovers |
| `path` / `receipt_path` | Forward route and its reverse |
| `receipt_verified` / `receipt_ticks` | RSA-PSS verification and return latency |
| `nodes_visited` | Size of the reached component |
| `bank_result` | Full `BankResult` of the successful payment |
| `events` | Ordered event trace |

`total_ticks` is `None` when nothing settled, which is why charts average only
successful runs and report `NO_ROUTE` separately.

## The narrative demo

`run_demo()` (CLI: `python -m meshpaysim demo`) builds an 8-relay chain with only
`relay-04` and `relay-07` online and **disables** `stop_on_success`. It uses a fixed
clock (`2026-12-12 14:30`) so fraud flags and TTL behave identically on every run.

The demo prints five sections:

1. **Sender creates and seals the packet** — amount, packet ID, nonce prefix, TTL,
   envelope ID, ciphertext size, and the privacy boundary.
2. **Mesh delivery** — every forward, drop and upload with tick and remaining hops.
3. **Bank result** — status, message, delivery/receipt paths, upload and duplicate
   counts, latency, receipt verification, fraud score and flags, balances.
4. **Replay** — submitting the captured envelope again returns `DUPLICATE` with the
   original outcome; the ledger is unchanged.
5. **Summary** — transport and the four guarantees demonstrated.

Observed result: `APPROVED`, path
`sender → relay-01 → relay-02 → relay-03 → relay-04`, 2 uploads, 1 duplicate,
receipt verified, sender Rs 5,000 → Rs 4,750, receiver Rs 0 → Rs 250.

`run_custom_demo(relays, online_fraction, seed, amount)` is the dashboard-friendly
variant: any chain length, any online fraction, amount in paise, and it always
continues after success so duplicates are visible.

`run_http_demo()` is the same scenario with the bank behind `BankHTTPServer` and an
`HttpBankClient` doing the upload. It proves the mesh is transport-agnostic.

## How it integrates

* **Packets** — the mesh never decrypts. It only reads `envelope_id`, calls
  `with_hop`-equivalent routing updates, and checks `is_stale`.
* **Bank** — uploads go through the `BankClient` protocol; duplicate uploads return
  `DUPLICATE` from the idempotency layer.
* **Fraud** — `observed_hops` is passed to the bank and becomes the `relay_hops`
  feature. It is a weak signal, because route metadata is not authenticated.
* **Attacks** — the flood scenario bypasses the mesh and calls the bank directly with
  50 threads; the mesh tests separately cover duplicate absorption.
* **Experiments** — success rate, latency and relay/hop curves all come from repeated
  `run()` calls with seeded topologies.
* **Dashboard** — the Live mesh tab draws `network.graph()` with `result.path`
  highlighted, and shows the event trace.

## Honest limits

* Flooding is bandwidth-hungry and has no reputation, incentive or congestion control.
* Relays can drop packets; the model has no delivery guarantee or retransmission.
* `route` and `hops_left` are visible and unauthenticated. A malicious relay can lie
  about them; the bank only treats hop count as a weak fraud feature.
* There is no mobility, interference, battery model or real Bluetooth behaviour.
* "Ticks" are not seconds; latency comparisons are relative, not wall-clock.
