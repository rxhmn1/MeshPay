"""Explainable fraud scoring for relayed offline payments.

The engine is deliberately rule-based rather than a black box.  Every point in
the score has a named reason, which is exactly what an analyst (or a viva
examiner) needs to see.  A synthetic labelled dataset and a threshold sweep let
us evaluate the rules like a small data-science experiment: precision, recall,
F1 and ROC-AUC, with the class imbalance made explicit.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Iterable


@dataclass(frozen=True)
class FraudFeatures:
    amount_paise: int
    sender_avg_paise: float = 0.0
    sender_std_paise: float = 0.0
    sender_tx_count: int = 0
    new_receiver: bool = False
    velocity_60s: int = 0
    unusual_hour: bool = False
    round_amount: bool = False
    relay_hops: int = 0
    receiver_fan_in: int = 0
    same_amount_count: int = 0
    recent_incidents: int = 0
    new_account: bool = False


@dataclass(frozen=True)
class RiskFlag:
    code: str
    points: int
    detail: str


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    flags: tuple[RiskFlag, ...]
    band: str
    blocked: bool

    @property
    def flag_codes(self) -> tuple[str, ...]:
        return tuple(flag.code for flag in self.flags)

    @property
    def explanations(self) -> tuple[str, ...]:
        return tuple(f"{flag.code} (+{flag.points}): {flag.detail}" for flag in self.flags)


class FraudEngine:
    """Weighted rules with a review band and a hard-block band."""

    def __init__(self, *, flag_threshold: int = 40, block_threshold: int = 80) -> None:
        if not 0 <= flag_threshold < block_threshold <= 100:
            raise ValueError("thresholds must satisfy 0 <= flag < block <= 100")
        self.flag_threshold = flag_threshold
        self.block_threshold = block_threshold

    def score(self, features: FraudFeatures) -> RiskAssessment:
        flags: list[RiskFlag] = []

        def add(code: str, points: int, detail: str) -> None:
            flags.append(RiskFlag(code=code, points=points, detail=detail))

        amount = features.amount_paise
        if features.sender_tx_count >= 3 and features.sender_avg_paise > 0:
            ratio = amount / features.sender_avg_paise
            if ratio > 5:
                add(
                    "amount_outlier",
                    35,
                    f"amount is {ratio:.1f}x the sender's average",
                )
            elif ratio > 3:
                add(
                    "amount_outlier",
                    25,
                    f"amount is {ratio:.1f}x the sender's average",
                )
            elif (
                features.sender_std_paise > 0
                and (amount - features.sender_avg_paise) / features.sender_std_paise > 3
            ):
                add(
                    "amount_outlier",
                    20,
                    "amount is more than 3 standard deviations above the sender's history",
                )

        if amount >= 2_000_000:
            add("large_amount", 20, "amount is at least Rs 20,000")
        elif amount >= 500_000:
            add("large_amount", 10, "amount is at least Rs 5,000")

        if features.new_receiver:
            add("new_receiver", 10, "sender has never paid this receiver before")
        if features.velocity_60s >= 5:
            add("high_velocity", 30, f"{features.velocity_60s} payments in the last 60 seconds")
        elif features.velocity_60s >= 3:
            add("high_velocity", 15, f"{features.velocity_60s} payments in the last 60 seconds")
        if features.unusual_hour:
            add("unusual_hour", 10, "payment originated between 00:00 and 05:59 local time")
        if features.round_amount:
            add("round_amount", 5, "round-hundred amount at or above Rs 1,000")
        if features.relay_hops >= 6:
            add("long_relay_chain", 15, f"packet traversed {features.relay_hops} relays")
        elif features.relay_hops >= 4:
            add("long_relay_chain", 8, f"packet traversed {features.relay_hops} relays")
        if features.receiver_fan_in >= 6:
            add("receiver_fan_in", 25, f"{features.receiver_fan_in} distinct senders paid this receiver recently")
        elif features.receiver_fan_in >= 4:
            add("receiver_fan_in", 15, f"{features.receiver_fan_in} distinct senders paid this receiver recently")
        if features.same_amount_count >= 3:
            add("same_amount_burst", 10, f"same amount sent {features.same_amount_count} times recently")
        if features.recent_incidents >= 2:
            add("replay_probing", 20, f"{features.recent_incidents} recent replay attempts attributed to this sender")
        elif features.recent_incidents == 1:
            add("replay_probing", 10, "one recent replay attempt attributed to this sender")
        if features.new_account:
            add("new_account", 5, "sender has fewer than two prior payments")

        score = min(100, sum(flag.points for flag in flags))
        if score >= 70:
            band = "high"
        elif score >= self.flag_threshold:
            band = "medium"
        else:
            band = "low"
        return RiskAssessment(
            score=score,
            flags=tuple(flags),
            band=band,
            blocked=score >= self.block_threshold,
        )


def synthetic_dataset(
    *, n_legit: int = 2000, n_fraud: int = 100, seed: int = 7
) -> list[tuple[FraudFeatures, int]]:
    """Build a seeded, deliberately imbalanced dataset for evaluation.

    Fraud is ~5% of rows.  The distributions are synthetic but chosen to make
    the rules measurable: fraud rows skew toward high amounts, new receivers,
    high velocity, long relay chains, and mule-like receiver fan-in.
    """
    rng = random.Random(seed)
    rows: list[tuple[FraudFeatures, int]] = []

    for label, count in ((0, n_legit), (1, n_fraud)):
        for _ in range(count):
            if label == 0:
                # About 8% of legitimate customers look unusual: travelling,
                # a wedding, a business trip, or a burst of small payments.
                # These become the false positives the threshold must trade off.
                unusual_case = rng.random() < 0.08
                amount = int(max(1_000, rng.lognormvariate(10.9, 0.95)))
                tx_count = rng.randint(0, 60)
                avg = amount * rng.uniform(0.7, 1.3)
                std = avg * rng.uniform(0.1, 0.5)
                new_receiver = rng.random() < (0.45 if unusual_case else 0.22)
                velocity = rng.choices(
                    [0, 1, 2, 3, 4, 5], [0.35, 0.25, 0.18, 0.12, 0.07, 0.03]
                )[0]
                if unusual_case:
                    velocity += rng.randint(1, 2)
                unusual = rng.random() < (0.20 if unusual_case else 0.04)
                hops = rng.randint(0, 5) if unusual_case else rng.randint(0, 3)
                fan_in = rng.randint(1, 5) if unusual_case else rng.randint(1, 3)
                same_amount = rng.randint(0, 3) if unusual_case else rng.randint(0, 1)
                incidents = 0
            else:
                # Fraud is deliberately not always loud.  Some cases hide
                # below the review threshold, which is what makes the
                # precision/recall trade-off meaningful.
                amount = int(max(5_000, rng.lognormvariate(11.2, 1.0)))
                tx_count = rng.randint(0, 30)
                avg = amount * rng.uniform(0.4, 1.1)
                std = avg * rng.uniform(0.1, 0.5)
                new_receiver = rng.random() < 0.60
                velocity = rng.choices(
                    [0, 1, 2, 3, 4, 5], [0.15, 0.20, 0.25, 0.20, 0.12, 0.08]
                )[0]
                unusual = rng.random() < 0.30
                hops = rng.randint(2, 6)
                fan_in = rng.randint(2, 7)
                same_amount = rng.randint(0, 3)
                incidents = rng.choices([0, 1, 2], [0.55, 0.30, 0.15])[0]

            features = FraudFeatures(
                amount_paise=amount,
                sender_avg_paise=avg,
                sender_std_paise=std,
                sender_tx_count=tx_count,
                new_receiver=new_receiver,
                velocity_60s=velocity,
                unusual_hour=unusual,
                round_amount=amount % 10_000 == 0 and amount >= 100_000,
                relay_hops=hops,
                receiver_fan_in=fan_in,
                same_amount_count=same_amount,
                recent_incidents=incidents,
                new_account=tx_count < 3,
            )
            rows.append((features, label))

    rng.shuffle(rows)
    return rows


def _confusion(scores: Iterable[int], labels: Iterable[int], threshold: float) -> dict[str, int]:
    tp = fp = tn = fn = 0
    for score, label in zip(scores, labels, strict=True):
        predicted = score >= threshold
        if predicted and label == 1:
            tp += 1
        elif predicted and label == 0:
            fp += 1
        elif not predicted and label == 1:
            fn += 1
        else:
            tn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def _prf(confusion: dict[str, int]) -> tuple[float, float, float]:
    tp, fp, fn = confusion["tp"], confusion["fp"], confusion["fn"]
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def _auc(scores: list[int], labels: list[int]) -> float:
    positives = [s for s, y in zip(scores, labels, strict=True) if y == 1]
    negatives = [s for s, y in zip(scores, labels, strict=True) if y == 0]
    if not positives or not negatives:
        return 0.0
    wins = 0.0
    for pos in positives:
        for neg in negatives:
            if pos > neg:
                wins += 1.0
            elif pos == neg:
                wins += 0.5
    return wins / (len(positives) * len(negatives))


def evaluate_dataset(
    rows: list[tuple[FraudFeatures, int]],
    engine: FraudEngine,
    *,
    threshold: int | None = None,
    step: int = 5,
) -> dict[str, Any]:
    """Evaluate the rule engine and return a JSON-serialisable report."""
    scores = [engine.score(features).score for features, _ in rows]
    labels = [label for _, label in rows]
    chosen = engine.flag_threshold if threshold is None else threshold

    sweep: list[dict[str, float]] = []
    best: dict[str, Any] | None = None
    for candidate in range(0, 101, step):
        confusion = _confusion(scores, labels, candidate)
        precision, recall, f1 = _prf(confusion)
        row = {
            "threshold": candidate,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }
        sweep.append(row)
        if best is None or f1 > float(best["f1"]):
            best = {**row, **confusion}

    confusion = _confusion(scores, labels, chosen)
    precision, recall, f1 = _prf(confusion)
    positives = sum(labels)
    return {
        "n": len(rows),
        "positives": positives,
        "negatives": len(rows) - positives,
        "fraud_rate": round(positives / len(rows), 4) if rows else 0.0,
        "threshold": chosen,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "auc": round(_auc(scores, labels), 4),
        "confusion": confusion,
        "best_threshold": best,
        "sweep": sweep,
        "scores": scores,
        "labels": labels,
    }
