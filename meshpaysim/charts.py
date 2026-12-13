"""Matplotlib charts for the simulation and evaluation results."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from .config import Status  # noqa: E402

COLORS = {
    "blue": "#2563eb",
    "green": "#16a34a",
    "orange": "#f59e0b",
    "red": "#dc2626",
    "slate": "#475569",
    "gray": "#94a3b8",
    "purple": "#7c3aed",
}

plt.rcParams.update(
    {
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "axes.edgecolor": "#cbd5e1",
        "axes.grid": True,
        "grid.color": "#e2e8f0",
        "grid.linewidth": 0.8,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "font.size": 10,
        "axes.titlesize": 12,
        "axes.titleweight": "bold",
        "legend.frameon": False,
    }
)


def _save(fig: plt.Figure, path: str | Path | None) -> plt.Figure:
    if path is not None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(target, dpi=160, bbox_inches="tight")
        plt.close(fig)
    return fig


def plot_success_vs_relays(rows: Iterable[dict[str, Any]], path: str | Path | None = None) -> plt.Figure:
    rows = list(rows)
    fractions = sorted({row["online_fraction"] for row in rows})
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    palette = [COLORS["blue"], COLORS["orange"], COLORS["green"], COLORS["purple"]]
    for index, fraction in enumerate(fractions):
        series = sorted(
            (row for row in rows if row["online_fraction"] == fraction),
            key=lambda row: row["relays"],
        )
        x = [row["relays"] for row in series]
        y = [row["success_rate"] * 100 for row in series]
        lower = [y_val - row["ci_low"] * 100 for y_val, row in zip(y, series)]
        upper = [row["ci_high"] * 100 - y_val for y_val, row in zip(y, series)]
        ax.errorbar(
            x,
            y,
            yerr=[lower, upper],
            marker="o",
            markersize=4,
            linewidth=2,
            capsize=3,
            color=palette[index % len(palette)],
            label=f"{int(round(fraction * 100))}% relays online",
        )
    ax.set_xlabel("Number of relay nodes")
    ax.set_ylabel("Payment success rate (%)")
    ax.set_title("Success rate versus number of relays")
    ax.set_ylim(-3, 105)
    ax.legend(title="Connectivity")
    fig.tight_layout()
    return _save(fig, path)


def plot_success_vs_hops(rows: Iterable[dict[str, Any]], path: str | Path | None = None) -> plt.Figure:
    rows = list(rows)
    fractions = sorted({row["online_fraction"] for row in rows})
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    palette = [COLORS["blue"], COLORS["orange"], COLORS["green"], COLORS["purple"]]
    for index, fraction in enumerate(fractions):
        series = sorted(
            (row for row in rows if row["online_fraction"] == fraction),
            key=lambda row: row["hops"],
        )
        x = [row["hops"] for row in series]
        y = [row["success_rate"] * 100 for row in series]
        lower = [y_val - row["ci_low"] * 100 for y_val, row in zip(y, series)]
        upper = [row["ci_high"] * 100 - y_val for y_val, row in zip(y, series)]
        ax.errorbar(
            x,
            y,
            yerr=[lower, upper],
            marker="o",
            markersize=4,
            linewidth=2,
            capsize=3,
            color=palette[index % len(palette)],
            label=f"{int(round(fraction * 100))}% relays online",
        )
    ax.set_xlabel("Relay chain depth (hops)")
    ax.set_ylabel("Payment success rate (%)")
    ax.set_title("Multi-hop delivery through a line of relays")
    ax.set_ylim(-3, 105)
    ax.legend(title="Connectivity")
    fig.tight_layout()
    return _save(fig, path)


def plot_latency(rows: Iterable[dict[str, Any]], path: str | Path | None = None) -> plt.Figure:
    rows = [row for row in rows if row["success_rate"] > 0]
    fractions = sorted({row["online_fraction"] for row in rows})
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    palette = [COLORS["blue"], COLORS["orange"], COLORS["green"], COLORS["purple"]]
    for index, fraction in enumerate(fractions):
        series = sorted(
            (row for row in rows if row["online_fraction"] == fraction),
            key=lambda row: row["relays"],
        )
        color = palette[index % len(palette)]
        x = [row["relays"] for row in series]
        ax.plot(
            x,
            [row["mean_delivery_ticks"] for row in series],
            marker="o",
            linewidth=2,
            color=color,
            label=f"{int(round(fraction * 100))}% online — mean to bank",
        )
        ax.plot(
            x,
            [row["p95_total_ticks"] for row in series],
            marker="s",
            linewidth=1.6,
            linestyle="--",
            color=color,
            alpha=0.75,
            label=f"{int(round(fraction * 100))}% online — p95 total",
        )
    ax.set_xlabel("Number of relay nodes")
    ax.set_ylabel("Ticks")
    ax.set_title("Delivery latency versus relay density")
    ax.legend(fontsize=8, ncol=2)
    fig.tight_layout()
    return _save(fig, path)


def plot_attack_outcomes(attacks: Iterable[Any], path: str | Path | None = None) -> plt.Figure:
    rows = [attack.to_dict() if hasattr(attack, "to_dict") else attack for attack in attacks]
    names = [row["name"] for row in rows][::-1]
    blocked = []
    approved = []
    for row in rows[::-1]:
        observed = row["observed"]
        approved_count = observed.get(Status.APPROVED, 0) + observed.get(Status.FLAGGED_APPROVED, 0)
        approved.append(approved_count)
        blocked.append(max(0, row["attempts"] - approved_count))

    fig, ax = plt.subplots(figsize=(9.2, 5.2))
    y = range(len(names))
    ax.barh(list(y), blocked, color=COLORS["green"], label="Blocked / absorbed")
    ax.barh(list(y), approved, left=blocked, color=COLORS["orange"], label="Approved")
    ax.set_yticks(list(y))
    ax.set_yticklabels(names)
    ax.set_xlabel("Attempts")
    ax.set_title("Attack suite: blocked attempts versus legitimate approvals")
    for index, row in enumerate(rows[::-1]):
        total = row["attempts"]
        ax.text(total + 0.4, index, "PASS" if row["passed"] else "FAIL", va="center", fontsize=8,
                color=COLORS["green"] if row["passed"] else COLORS["red"], fontweight="bold")
    ax.legend(loc="lower right")
    ax.set_xlim(0, max(row["attempts"] for row in rows) + 5)
    fig.tight_layout()
    return _save(fig, path)


def plot_fraud_scores(evaluation: dict[str, Any], path: str | Path | None = None) -> plt.Figure:
    scores = evaluation["scores"]
    labels = evaluation["labels"]
    legit = [score for score, label in zip(scores, labels, strict=True) if label == 0]
    fraud = [score for score, label in zip(scores, labels, strict=True) if label == 1]
    bins = list(range(0, 105, 5))
    fig, ax = plt.subplots(figsize=(8.6, 4.8))
    ax.hist(legit, bins=bins, alpha=0.75, color=COLORS["blue"], label=f"Legitimate (n={len(legit)})")
    ax.hist(fraud, bins=bins, alpha=0.75, color=COLORS["red"], label=f"Fraud (n={len(fraud)})")
    ax.axvline(
        evaluation["threshold"],
        color=COLORS["orange"],
        linestyle="--",
        linewidth=2,
        label=f"Review threshold = {evaluation['threshold']}",
    )
    ax.set_yscale("log")
    ax.set_xlabel("Rule-engine risk score")
    ax.set_ylabel("Transactions (log scale)")
    ax.set_title("Fraud score distribution on a 5%-fraud synthetic dataset")
    ax.legend()
    fig.tight_layout()
    return _save(fig, path)


def plot_precision_recall(evaluation: dict[str, Any], path: str | Path | None = None) -> plt.Figure:
    sweep = sorted(evaluation["sweep"], key=lambda row: row["threshold"])
    thresholds = [row["threshold"] for row in sweep]
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    ax.plot(thresholds, [row["precision"] * 100 for row in sweep], linewidth=2, color=COLORS["blue"], label="Precision")
    ax.plot(thresholds, [row["recall"] * 100 for row in sweep], linewidth=2, color=COLORS["green"], label="Recall")
    ax.plot(thresholds, [row["f1"] * 100 for row in sweep], linewidth=2, linestyle="--", color=COLORS["orange"], label="F1")
    ax.axvline(evaluation["threshold"], color=COLORS["red"], linestyle=":", linewidth=1.5, label="Chosen threshold")
    ax.set_xlabel("Risk-score threshold")
    ax.set_ylabel("Score (%)")
    ax.set_title("Precision / recall trade-off when choosing a review threshold")
    ax.set_ylim(-3, 105)
    ax.legend()
    fig.tight_layout()
    return _save(fig, path)


def topology_figure(
    graph: dict[str, Any],
    *,
    path: Iterable[str] | None = None,
    title: str = "Mesh topology",
    figsize: tuple[float, float] = (9.0, 4.6),
) -> plt.Figure:
    nodes = {node["node_id"]: node for node in graph["nodes"]}
    fig, ax = plt.subplots(figsize=figsize)
    for edge in graph["edges"]:
        a = nodes[edge["source"]]
        b = nodes[edge["target"]]
        ax.plot([a["x"], b["x"]], [a["y"], b["y"]], color="#cbd5e1", linewidth=1, zorder=1)

    highlighted = list(path or [])
    for first, second in zip(highlighted, highlighted[1:]):
        if first in nodes and second in nodes:
            a, b = nodes[first], nodes[second]
            ax.plot([a["x"], b["x"]], [a["y"], b["y"]], color=COLORS["red"], linewidth=3, zorder=2)

    for node in graph["nodes"]:
        if node["kind"] == "sender":
            color, marker, size = COLORS["blue"], "*", 260
        elif node["kind"] == "receiver":
            color, marker, size = COLORS["orange"], "s", 150
        elif node["online"]:
            color, marker, size = COLORS["green"], "o", 90
        else:
            color, marker, size = COLORS["gray"], "o", 70
        ax.scatter(node["x"], node["y"], c=color, marker=marker, s=size, edgecolors="white", linewidths=1, zorder=3)
        if node["kind"] != "relay" or node["node_id"] in highlighted:
            ax.annotate(
                node["node_id"],
                (node["x"], node["y"]),
                textcoords="offset points",
                xytext=(6, 6),
                fontsize=8,
                color=COLORS["slate"],
            )

    ax.set_title(title)
    ax.set_xlabel("metres (simulated)")
    ax.set_ylabel("metres (simulated)")
    ax.set_aspect("equal", adjustable="datalim")
    ax.scatter([], [], c=COLORS["green"], marker="o", label="Online relay")
    ax.scatter([], [], c=COLORS["gray"], marker="o", label="Offline relay")
    ax.scatter([], [], c=COLORS["blue"], marker="*", s=150, label="Sender (offline)")
    ax.scatter([], [], c=COLORS["orange"], marker="s", label="Receiver")
    ax.legend(loc="best", fontsize=8)
    fig.tight_layout()
    return fig


def plot_topology(
    graph: dict[str, Any],
    path: str | Path | None = None,
    *,
    highlight_path: Iterable[str] | None = None,
    title: str = "Mesh topology and delivery path",
) -> plt.Figure:
    fig = topology_figure(graph, path=highlight_path, title=title)
    return _save(fig, path)
