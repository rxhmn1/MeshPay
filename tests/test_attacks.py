from __future__ import annotations

from meshpaysim.attacks import run_all_attacks
from meshpaysim.config import Status


def test_all_attack_scenarios_pass():
    results = run_all_attacks()
    failures = [result for result in results if not result.passed]
    assert not failures, [(result.name, result.observed) for result in failures]
    assert len(results) == 10


def test_replay_and_flood_never_double_charge():
    results = {result.name: result for result in run_all_attacks()}
    replay = results["Exact replay"]
    flood = results["Concurrent duplicate flood"]
    assert replay.observed == {Status.APPROVED: 1, Status.DUPLICATE: 1}
    assert replay.sender_delta_paise == -50_000
    assert flood.observed == {Status.APPROVED: 1, Status.DUPLICATE: 49}
    assert flood.sender_delta_paise == -50_000
    assert replay.total_supply_delta_paise == 0
    assert flood.total_supply_delta_paise == 0


def test_tamper_and_forgery_are_blocked_without_money_movement():
    results = {result.name: result for result in run_all_attacks()}
    for name in (
        "Ciphertext tampering",
        "Wrapped-key tampering",
        "Expired packet",
        "Future-dated packet",
        "Forged sender signature",
        "Unknown sender",
    ):
        check = results[name]
        assert check.sender_delta_paise == 0
        assert check.receiver_delta_paise == 0
        assert check.total_supply_delta_paise == 0
