from __future__ import annotations

import pytest

from meshpaysim.fraud import (
    FraudEngine,
    FraudFeatures,
    evaluate_dataset,
    synthetic_dataset,
)


def test_risk_flags_are_explainable():
    engine = FraudEngine()
    assessment = engine.score(
        FraudFeatures(
            amount_paise=600_000,
            sender_avg_paise=100_000,
            sender_std_paise=20_000,
            sender_tx_count=10,
            new_receiver=True,
            velocity_60s=5,
            unusual_hour=True,
            relay_hops=6,
            receiver_fan_in=6,
            same_amount_count=3,
            recent_incidents=2,
        )
    )
    assert assessment.score == 100
    assert assessment.blocked
    assert assessment.band == "high"
    assert "amount_outlier" in assessment.flag_codes
    assert "high_velocity" in assessment.flag_codes
    assert any("amount is" in line for line in assessment.explanations)


def test_clean_payment_scores_low():
    engine = FraudEngine()
    assessment = engine.score(
        FraudFeatures(
            amount_paise=25_000,
            sender_avg_paise=30_000,
            sender_std_paise=5_000,
            sender_tx_count=25,
            new_receiver=False,
            velocity_60s=0,
            unusual_hour=False,
            relay_hops=1,
            receiver_fan_in=1,
        )
    )
    assert assessment.score == 0
    assert assessment.band == "low"
    assert not assessment.blocked


def test_threshold_validation():
    with pytest.raises(ValueError):
        FraudEngine(flag_threshold=80, block_threshold=80)
    with pytest.raises(ValueError):
        FraudEngine(flag_threshold=-1)
    with pytest.raises(ValueError):
        FraudEngine(block_threshold=101)


def test_synthetic_dataset_is_imbalanced_and_evaluable():
    engine = FraudEngine()
    rows = synthetic_dataset(n_legit=2000, n_fraud=100, seed=2026)
    evaluation = evaluate_dataset(rows, engine)
    assert evaluation["n"] == 2100
    assert evaluation["positives"] == 100
    assert evaluation["fraud_rate"] == pytest.approx(100 / 2100, rel=0.01)
    assert evaluation["auc"] > 0.85
    assert evaluation["precision"] > 0.40
    assert evaluation["recall"] > 0.40
    assert evaluation["f1"] > 0.45
    assert len(evaluation["sweep"]) > 10
    assert evaluation["sweep"][0]["recall"] == 1.0


def test_dataset_generation_is_reproducible():
    first = synthetic_dataset(n_legit=20, n_fraud=5, seed=99)
    second = synthetic_dataset(n_legit=20, n_fraud=5, seed=99)
    assert first == second
