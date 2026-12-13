"""Reproducible experiments, CSV/JSON output, and chart generation."""

from __future__ import annotations

import csv
import json
import math
import statistics
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import charts
from .attacks import run_all_attacks
from .bank import BankServer
from .client import InProcessBankClient
from .demo import run_demo
from .fraud import FraudEngine, evaluate_dataset, synthetic_dataset
from .mesh import chain_topology, random_topology
from .packet import PaymentPayload, seal_payment

SENDER_VPA = "asha@demo"
RECEIVER_VPA = "ravi@demo"
EXPERIMENT_BALANCE = 10**12  # deliberately huge; experiments must not run out
EXPERIMENT_AMOUNT = 50_000
SEED = 2026
Progress = Callable[[str, float], None]


def _notify(progress: Progress | None, message: str, fraction: float) -> None:
    if progress is not None:
        progress(message, max(0.0, min(1.0, fraction)))


def _wilson(successes: int, trials: int, z: float = 1.96) -> tuple[float, float]:
    if trials <= 0:
        return 0.0, 0.0
    p = successes / trials
    denominator = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / denominator
    margin = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / denominator
    return max(0.0, centre - margin), min(1.0, centre + margin)


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    position = (len(ordered) - 1) * percentile / 100
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    weight = position - lower
    return float(ordered[lower] * (1 - weight) + ordered[upper] * weight)


def _mean(values: list[float]) -> float | None:
    return round(statistics.fmean(values), 2) if values else None


def _setup_runner() -> tuple[BankServer, InProcessBankClient, Any]:
    bank = BankServer()
    bank.create_account(SENDER_VPA, EXPERIMENT_BALANCE)
    bank.create_account(RECEIVER_VPA, 0)
    sender_key = bank.register_new_device(SENDER_VPA)
    return bank, InProcessBankClient(bank), sender_key


def _run_trial(
    bank: BankServer,
    sender_key: Any,
    network: Any,
    sender_id: str,
    receiver_id: str,
) -> Any:
    bank.reset_state()
    payload = PaymentPayload.create(
        SENDER_VPA,
        RECEIVER_VPA,
        EXPERIMENT_AMOUNT,
        ttl_seconds=120,
    )
    envelope = seal_payment(payload, sender_key, bank.encryption_public_key)
    return network.run(sender_id, envelope, receiver_id=receiver_id, max_ticks=40)


def run_success_vs_relays(
    *,
    relay_counts: list[int] | None = None,
    online_fractions: list[float] | None = None,
    trials: int = 60,
    seed: int = SEED,
    progress: Progress | None = None,
) -> list[dict[str, Any]]:
    relay_counts = relay_counts or [0, 2, 4, 6, 8, 10, 14, 18, 24, 30, 40]
    online_fractions = online_fractions or [0.1, 0.3, 0.6]
    bank, client, sender_key = _setup_runner()
    rows: list[dict[str, Any]] = []
    total = len(relay_counts) * len(online_fractions)
    step = 0
    for fraction in online_fractions:
        for relays in relay_counts:
            step += 1
            _notify(
                progress,
                f"success vs relays: {relays} relays, {int(fraction * 100)}% online",
                step / total,
            )
            successes = 0
            delivery_ticks: list[float] = []
            total_ticks: list[float] = []
            uploads: list[float] = []
            duplicates: list[float] = []
            for trial in range(trials):
                trial_seed = seed + relays * 1009 + int(fraction * 1000) * 17 + trial
                network, sender_id, receiver_id = random_topology(
                    relays,
                    client,
                    online_fraction=fraction,
                    seed=trial_seed,
                    width=120.0,
                    height=60.0,
                    radio_range=26.0,
                    link_loss=0.08,
                    upload_prob=0.90,
                )
                result = _run_trial(bank, sender_key, network, sender_id, receiver_id)
                uploads.append(result.uploads)
                duplicates.append(result.duplicates)
                if result.approved:
                    successes += 1
                    delivery_ticks.append(float(result.delivery_ticks or 0))
                    total_ticks.append(float(result.total_ticks or 0))
            low, high = _wilson(successes, trials)
            rows.append(
                {
                    "relays": relays,
                    "online_fraction": fraction,
                    "runs": trials,
                    "successes": successes,
                    "success_rate": round(successes / trials, 4),
                    "ci_low": round(low, 4),
                    "ci_high": round(high, 4),
                    "mean_delivery_ticks": _mean(delivery_ticks),
                    "mean_total_ticks": _mean(total_ticks),
                    "p95_total_ticks": round(_percentile(total_ticks, 95) or 0, 2)
                    if total_ticks
                    else None,
                    "mean_uploads": _mean(uploads),
                    "mean_duplicates": _mean(duplicates),
                }
            )
    return rows


def run_success_vs_hops(
    *,
    hop_counts: list[int] | None = None,
    online_fractions: list[float] | None = None,
    trials: int = 50,
    seed: int = SEED,
    progress: Progress | None = None,
) -> list[dict[str, Any]]:
    hop_counts = hop_counts or [1, 2, 3, 4, 5, 6, 7, 8, 10]
    online_fractions = online_fractions or [0.2, 0.4, 0.7]
    bank, client, sender_key = _setup_runner()
    rows: list[dict[str, Any]] = []
    total = len(hop_counts) * len(online_fractions)
    step = 0
    for fraction in online_fractions:
        for hops in hop_counts:
            step += 1
            _notify(
                progress,
                f"success vs hops: {hops} hops, {int(fraction * 100)}% online",
                step / total,
            )
            successes = 0
            delivery_ticks: list[float] = []
            total_ticks: list[float] = []
            for trial in range(trials):
                trial_seed = seed + hops * 2017 + int(fraction * 1000) * 19 + trial
                network, sender_id, receiver_id = chain_topology(
                    hops,
                    client,
                    online_fraction=fraction,
                    seed=trial_seed,
                    spacing=24.0,
                    radio_range=28.0,
                    link_loss=0.12,
                    upload_prob=1.0,
                )
                result = _run_trial(bank, sender_key, network, sender_id, receiver_id)
                if result.approved:
                    successes += 1
                    delivery_ticks.append(float(result.delivery_ticks or 0))
                    total_ticks.append(float(result.total_ticks or 0))
            low, high = _wilson(successes, trials)
            rows.append(
                {
                    "hops": hops,
                    "online_fraction": fraction,
                    "runs": trials,
                    "successes": successes,
                    "success_rate": round(successes / trials, 4),
                    "ci_low": round(low, 4),
                    "ci_high": round(high, 4),
                    "mean_delivery_ticks": _mean(delivery_ticks),
                    "mean_total_ticks": _mean(total_ticks),
                    "p95_total_ticks": round(_percentile(total_ticks, 95) or 0, 2)
                    if total_ticks
                    else None,
                }
            )
    return rows


def run_fraud_evaluation() -> dict[str, Any]:
    rows = synthetic_dataset(n_legit=2000, n_fraud=100, seed=SEED)
    engine = FraudEngine()
    return evaluate_dataset(rows, engine)


def compute_experiments(
    *,
    trials: int = 60,
    relay_counts: list[int] | None = None,
    online_fractions: list[float] | None = None,
    hop_counts: list[int] | None = None,
    hop_fractions: list[float] | None = None,
    seed: int = SEED,
    progress: Progress | None = None,
) -> dict[str, Any]:
    relays = run_success_vs_relays(
        relay_counts=relay_counts,
        online_fractions=online_fractions,
        trials=trials,
        seed=seed,
        progress=lambda message, fraction: _notify(progress, message, fraction * 0.55),
    )
    _notify(progress, "multi-hop chain experiments", 0.60)
    hops = run_success_vs_hops(
        hop_counts=hop_counts,
        online_fractions=hop_fractions,
        trials=max(20, trials // 2),
        seed=seed + 1,
        progress=lambda message, fraction: _notify(progress, message, 0.60 + fraction * 0.20),
    )
    _notify(progress, "running the attack suite", 0.84)
    attacks = [attack.to_dict() for attack in run_all_attacks()]
    _notify(progress, "evaluating the fraud rules", 0.92)
    fraud = run_fraud_evaluation()
    _notify(progress, "building the demonstration topology", 0.97)
    demo = run_demo(seed=7, verbose=False)
    _notify(progress, "experiments complete", 1.0)
    return {
        "relays": relays,
        "hops": hops,
        "attacks": attacks,
        "fraud": fraud,
        "demo": demo,
        "trials": trials,
        "seed": seed,
    }


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fields = sorted({key for row in rows for key in row})
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def run_all_experiments(
    *,
    out_dir: str | Path = "results",
    charts_dir: str | Path = "charts",
    trials: int = 60,
    seed: int = SEED,
    progress: Progress | None = None,
) -> dict[str, Any]:
    out = Path(out_dir)
    chart_dir = Path(charts_dir)
    out.mkdir(parents=True, exist_ok=True)
    chart_dir.mkdir(parents=True, exist_ok=True)

    data = compute_experiments(trials=trials, seed=seed, progress=progress)
    relays = data["relays"]
    hops = data["hops"]
    attacks = data["attacks"]
    fraud = data["fraud"]
    demo = data["demo"]

    _write_json(out / "success_vs_relays.json", relays)
    _write_csv(out / "success_vs_relays.csv", relays)
    _write_json(out / "success_vs_hops.json", hops)
    _write_csv(out / "success_vs_hops.csv", hops)
    _write_json(out / "attacks.json", attacks)
    _write_json(out / "fraud_eval.json", fraud)
    _write_json(out / "demo_run.json", demo.to_dict())

    chart_paths = {
        "success_vs_relays": chart_dir / "success_vs_relays.png",
        "success_vs_hops": chart_dir / "success_vs_hops.png",
        "latency_vs_relays": chart_dir / "latency_vs_relays.png",
        "attack_outcomes": chart_dir / "attack_outcomes.png",
        "fraud_scores": chart_dir / "fraud_scores.png",
        "precision_recall": chart_dir / "precision_recall.png",
        "mesh_topology": chart_dir / "mesh_topology.png",
    }
    charts.plot_success_vs_relays(relays, chart_paths["success_vs_relays"])
    charts.plot_success_vs_hops(hops, chart_paths["success_vs_hops"])
    charts.plot_latency(relays, chart_paths["latency_vs_relays"])
    charts.plot_attack_outcomes(attacks, chart_paths["attack_outcomes"])
    charts.plot_fraud_scores(fraud, chart_paths["fraud_scores"])
    charts.plot_precision_recall(fraud, chart_paths["precision_recall"])
    charts.plot_topology(
        demo.network.graph(),
        chart_paths["mesh_topology"],
        highlight_path=demo.mesh_result.path,
    )

    summary = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "seed": seed,
        "trials_per_point": trials,
        "relays": {
            "points": len(relays),
            "best_success_rate": max(row["success_rate"] for row in relays),
            "max_relays": max(row["relays"] for row in relays),
        },
        "hops": {
            "points": len(hops),
            "best_success_rate": max(row["success_rate"] for row in hops),
            "max_hops": max(row["hops"] for row in hops),
        },
        "attacks": {
            "total": len(attacks),
            "passed": sum(1 for attack in attacks if attack["passed"]),
            "failed": [attack["name"] for attack in attacks if not attack["passed"]],
        },
        "fraud": {
            "n": fraud["n"],
            "fraud_rate": fraud["fraud_rate"],
            "precision": fraud["precision"],
            "recall": fraud["recall"],
            "f1": fraud["f1"],
            "auc": fraud["auc"],
            "threshold": fraud["threshold"],
            "best_threshold": fraud["best_threshold"]["threshold"],
        },
        "demo": {
            "status": demo.mesh_result.status,
            "path": list(demo.mesh_result.path),
            "uploads": demo.mesh_result.uploads,
            "duplicates": demo.mesh_result.duplicates,
            "receipt_verified": demo.mesh_result.receipt_verified,
        },
        "charts": {name: str(path) for name, path in chart_paths.items()},
        "results": {
            "relays_json": str(out / "success_vs_relays.json"),
            "relays_csv": str(out / "success_vs_relays.csv"),
            "hops_json": str(out / "success_vs_hops.json"),
            "hops_csv": str(out / "success_vs_hops.csv"),
            "attacks_json": str(out / "attacks.json"),
            "fraud_json": str(out / "fraud_eval.json"),
            "demo_json": str(out / "demo_run.json"),
        },
    }
    _write_json(out / "summary.json", summary)
    return summary
