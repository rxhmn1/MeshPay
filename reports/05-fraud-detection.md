# 05 — Fraud detection

**File:** `meshpaysim/fraud.py`

## What it is

A deterministic, **explainable** rule engine that scores authenticated payments from
0 to 100. It is not a black box: every point comes with a named flag and a sentence
an analyst can read. The bank calls it after authentication and freshness checks but
before money moves.

The engine has two thresholds:

* `flag_threshold=40` — at or above this, the payment settles as `FLAGGED_APPROVED`
  and enters a review queue.
* `block_threshold=80` — at or above this, the bank returns `BLOCKED_FRAUD` and moves
  no money.

Thresholds are validated as `0 <= flag < block <= 100`.

## Features and points

| Flag | Condition | Points |
| --- | --- | --- |
| `amount_outlier` | amount > 5× sender average (needs ≥ 3 prior payments) | 35 |
| | amount > 3× average | 25 |
| | amount > 3 standard deviations above average | 20 |
| `large_amount` | ≥ Rs 20,000 | 20 |
| | ≥ Rs 5,000 | 10 |
| `new_receiver` | first payment to this receiver | 10 |
| `high_velocity` | ≥ 5 payments in 60 s | 30 |
| | ≥ 3 payments in 60 s | 15 |
| `unusual_hour` | local hour 00:00–05:59 | 10 |
| `round_amount` | round hundreds and ≥ Rs 1,000 | 5 |
| `long_relay_chain` | ≥ 6 observed hops | 15 |
| | ≥ 4 observed hops | 8 |
| `receiver_fan_in` | ≥ 6 distinct recent senders | 25 |
| | ≥ 4 distinct recent senders | 15 |
| `same_amount_burst` | same amount ≥ 3 times in 10 min | 10 |
| `replay_probing` | ≥ 2 recent replay incidents | 20 |
| | 1 recent replay incident | 10 |
| `new_account` | fewer than 2 prior payments | 5 |

Scores are capped at 100. Bands: `high` at ≥ 70, `medium` at ≥ flag threshold,
otherwise `low`. `RiskAssessment` carries the score, the tuple of `RiskFlag`s, the
band, and a `blocked` boolean. `flag_codes` and `explanations` give the UI and audit
log readable output.

## Where the features come from

The bank (`_build_fraud_features`) derives them from the authenticated payload and
account state:

* sender's debit history → average, standard deviation, transaction count, recent
  velocity, prior receivers, repeated amounts;
* receiver's recent credits → distinct-sender fan-in;
* bank clock → local hour;
* replay incidents recorded by the nonce check;
* `observed_hops` passed by the mesh → relay chain length.

This means fraud scoring sees only **authenticated** data. A forged packet is rejected
at `BAD_SIGNATURE` and never reaches the scorer.

## Synthetic evaluation

`synthetic_dataset(n_legit=2000, n_fraud=100, seed=2026)` generates 2,100 labelled
transactions with a 4.76% fraud rate. It is deliberately imbalanced and deliberately
overlapping:

* About 8% of legitimate rows are "unusual but legitimate" — travel, weddings, bursts
  of small payments — which become false positives.
* Fraud rows skew toward high amounts, new receivers, higher velocity, longer relay
  chains, mule-like fan-in and replay incidents, but not every fraud row is loud.

`evaluate_dataset` computes a threshold sweep (0–100 in steps of 5), confusion matrix,
precision, recall, F1 and ROC-AUC (via pairwise ranking). It also reports the
F1-maximising threshold.

### Current results (seed 2026, threshold 40)

| Metric | Value |
| --- | --- |
| Rows | 2,100 |
| Positives | 100 (4.76%) |
| Precision | 0.504 |
| Recall | 0.620 |
| F1 | 0.556 |
| AUC | 0.956 |
| Best-F1 threshold | 40 |

Selected sweep points:

| Threshold | Precision | Recall | F1 |
| --- | --- | --- | --- |
| 35 | 0.432 | 0.700 | 0.534 |
| 40 | 0.504 | 0.620 | 0.556 |
| 45 | 0.618 | 0.470 | 0.534 |
| 50 | 0.705 | 0.430 | 0.534 |
| 55 | 0.762 | 0.320 | 0.451 |

**Reading the numbers honestly.** AUC 0.956 says the rules rank fraudulent transactions
well. The default threshold favours recall because a review queue is cheaper than a
missed fraud; precision around 0.50 means about half of flagged transactions are
legitimate. Raising the threshold to 45–50 cuts false positives but misses more fraud.
The right operating point depends on the cost of manual review versus the cost of a
missed fraud — the sweep exists so that choice is explicit, not hidden.

The dataset is **written by the same project as the rules**, so these metrics validate
the evaluation pipeline and the rules' internal consistency. They are not evidence of
real-world fraud performance.

## How it integrates

* **Bank** — `BankServer` owns a `FraudEngine` (pluggable) and calls `score` inside
  `_process_authenticated`. `BLOCKED_FRAUD` prevents settlement; `FLAGGED_APPROVED`
  settles but records the score, band and flags in the ledger and audit log.
* **Replay protection** — `REPLAY` outcomes feed `_incidents`, which later raises
  `replay_probing`. This is a cross-feature signal: an attacker probing the nonce
  store makes future payments from that sender look riskier.
* **Mesh** — `observed_hops` becomes `relay_hops`. It is a weak signal because the
  route is not authenticated; a relay could under- or over-report it.
* **Experiments** — `run_fraud_evaluation()` writes `results/fraud_eval.json`, which
  includes the full sweep, scores and labels for charting.
* **Charts** — `charts.plot_fraud_scores` shows the score histogram by class;
  `charts.plot_precision_recall` shows the threshold trade-off.
* **Dashboard** — the Fraud tab lets you move both thresholds and recomputes metrics,
  the histogram, the PR curve and the highest-scoring transactions live.
* **Tests** — `tests/test_fraud.py` checks clean low scores, an obvious high-risk
  profile, threshold validation, dataset reproducibility and metric floors.

## Limitations

* Rules are hand-tuned; they are not learned from production data.
* The dataset is synthetic and shares assumptions with the rules.
* No concept drift, adversary adaptation, or feedback loop from analyst decisions.
* `unusual_hour` depends on the bank's local timezone; the demo fixes its clock to
  keep this reproducible.
* Feature history is in memory and resets between experiment trials.
* A stolen device with a valid key can still produce a "clean-looking" payment until
  velocity or amount rules catch it.
