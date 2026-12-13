# 06 — Experiments and charts

**Files:** `meshpaysim/experiments.py`, `meshpaysim/charts.py` — run with
`python -m meshpaysim simulate --trials 60`

## What it is

A reproducible experiment harness that turns the simulation into evidence:

* how relay density affects payment success,
* how chain depth affects success and latency,
* whether the attack suite holds,
* how well the fraud rules separate fraud from legitimate traffic,
* what the demo topology and delivery path look like.

It writes machine-readable results (`results/*.json`, `*.csv`) and presentation
charts (`charts/*.png`). Progress is reported as a fraction so the CLI can stream a
progress bar even during long runs.

## Experimental design

### Shared setup

One bank, one sender key, one client. Between trials, `bank.reset_state()` restores
initial balances and clears results, nonces, incidents, ledger and audit. That keeps
trials independent without paying RSA key generation costs on every trial.

Each trial creates a fresh payment with a new packet ID and nonce and runs the mesh
for up to 40 ticks. Success means the mesh obtained an approved bank result.

### Success vs relays

* Relay counts: `0, 2, 4, 6, 8, 10, 14, 18, 24, 30, 40`.
* Online fractions: `10%, 30%, 60%`.
* 60 trials per point → 33 points.
* Random topology, 8% link loss, 90% upload probability, radio range 26 in a 120×60 m
  area.
* Seeds are derived from `seed + relays*1009 + fraction*1000*17 + trial`, so every
  point is reproducible.

### Success vs hops

* Hop counts (chain length): `1, 2, 3, 4, 5, 6, 7, 8, 10`.
* Online fractions: `20%, 40%, 70%`.
* `max(20, trials // 2)` = 30 trials per point at the default 60 → 27 points.
* Chain topology, spacing 24 m, radio range 28 m, 12% link loss, upload probability 1.
* Seeded independently (`seed + 1`).

### Statistics

* Success rate is `successes / trials`.
* 95% confidence intervals use the **Wilson score interval**, which behaves better
  than the normal approximation near 0% and 100%.
* Latency is measured in ticks: `delivery_ticks` (sender → bank) and `total_ticks`
  (delivery + receipt return).
* Mean and p95 total ticks are computed **only over successful runs**. If a point has
  no successes, latency fields are `None` and the latency chart skips it.

### Attack and fraud stages

The same run executes all ten attacks and evaluates the fraud dataset
(`n_legit=2000`, `n_fraud=100`, seed 2026), then builds the demo topology with its
successful path highlighted.

## Chart inventory

| Chart | What it shows | How to read it |
| --- | --- | --- |
| `success_vs_relays.png` | Success rate vs relay count, one line per online fraction | Error bars are 95% Wilson intervals; steep rise means coverage improves quickly |
| `success_vs_hops.png` | Success rate vs chain depth | In a chain, more relays mean more chances that one is online, at the cost of hops |
| `latency_vs_relays.png` | Mean delivery ticks (solid) and p95 total ticks (dashed), one line pair per online fraction | Only successful runs; shows the latency cost of density without mixing connectivity levels |
| `attack_outcomes.png` | Blocked/absorbed vs legitimate approvals per scenario | Horizontal bars with PASS/FAIL labels |
| `fraud_scores.png` | Score histogram for legitimate vs fraud rows (log y) | Overlap shows why no threshold is perfect |
| `precision_recall.png` | Precision, recall and F1 across thresholds | Vertical line marks the chosen review threshold |
| `mesh_topology.png` | Demo network graph with the delivery path in red | Green = online relay, gray = offline, star = sender, square = receiver |

## Output files

```
results/summary.json              aggregate headline numbers + paths
results/success_vs_relays.json    per-point rows (JSON)
results/success_vs_relays.csv     per-point rows (CSV)
results/success_vs_hops.json      per-point rows
results/success_vs_hops.csv       per-point rows
results/attacks.json              all ten scenarios with deltas
results/fraud_eval.json           metrics, confusion, sweep, scores, labels
results/demo_run.json             full demo payload, envelope, events, ledger, graph
charts/*.png                      seven charts
```

`summary.json` is the entry point: seed, trials per point, best success rates, attack
pass count, fraud metrics, demo outcome, and paths to every artifact.

## Current run (seed 2026, 60 trials)

```
Relay curve: 100.0% best success up to 40 relays
Hop curve:   100.0% best success up to 10 hops
Attacks:     10/10 passed
Fraud:       precision 0.504, recall 0.620, F1 0.556, AUC 0.956 at threshold 40
Demo:        APPROVED, 2 uploads, 1 duplicate, receipt verified=True
```

Representative relay results at 30% online:

| Relays | Mean ticks to bank | p95 total ticks |
| --- | --- | --- |
| 6 | 2.71 | 4.4 |
| 18 | 3.58 | 8.0 |
| 40 | 2.67 | 4.0 |

The non-monotonic shape is expected: sparse networks need more hops to find an online
relay, while very dense networks have more direct paths and more simultaneous uploads.
The success curve is the cleaner signal; latency depends on topology and loss.

Representative chain results at 40% online:

| Hops | Success | Mean total ticks |
| --- | --- | --- |
| 1 | 33% | 2.0 |
| 4 | 63% | 3.9 |
| 7 | 73% | 4.4 |
| 10 | 77% | 4.9 |

A single relay only succeeds when that one relay happens to be online (and the link
survives). Longer chains increase coverage but add store-and-forward delay.

## How it integrates

* **Mesh** supplies `MeshRunResult`, which is aggregated here.
* **Bank** supplies the shared settlement engine; `reset_state()` isolates trials.
* **Attacks** and **fraud** are invoked directly and serialized.
* **Charts** are pure functions that either return a matplotlib figure (for
  Streamlit) or save a PNG (for the CLI).
* **CLI** prints progress and a human summary; `--json` prints the summary object.
* **Dashboard** reuses the same experiment functions with smaller trial counts and
  caches results.

## Caveats

* Trial counts of 30–60 give wide confidence intervals; small differences between
  adjacent points are not meaningful.
* Topologies are synthetic; real pedestrian density, mobility and radio behaviour
  differ.
* Latency is in ticks, not seconds.
* With `--trials` very low, confidence intervals become wide and curves noisy.
* Experiment results depend on the seed; the seed is recorded in `summary.json` for
  reproducibility.
