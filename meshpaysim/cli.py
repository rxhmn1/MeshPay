"""Command-line interface: ``python -m meshpaysim <command>``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .attacks import run_all_attacks
from .bank import BankServer
from .bank_http import BankHTTPServer
from .demo import run_demo, run_http_demo
from .experiments import run_all_experiments

DEMO_SENDER = "asha@demo"
DEMO_RECEIVER = "ravi@demo"


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    text_rows = [[str(cell) for cell in row] for row in rows]
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in text_rows))
        if text_rows
        else len(headers[index])
        for index in range(len(headers))
    ]
    lines = [
        "  ".join(headers[index].ljust(widths[index]) for index in range(len(headers))),
        "  ".join("-" * width for width in widths),
    ]
    for row in text_rows:
        lines.append("  ".join(row[index].ljust(widths[index]) for index in range(len(headers))))
    return "\n".join(lines)


def _cmd_demo(args: argparse.Namespace) -> int:
    run = (run_http_demo if args.http else run_demo)(seed=args.seed, verbose=not args.json)
    if args.json:
        print(json.dumps(run.to_dict(), indent=2))
    return 0 if run.mesh_result.approved else 1


def _cmd_attack(args: argparse.Namespace) -> int:
    results = run_all_attacks()
    if args.json:
        print(json.dumps([result.to_dict() for result in results], indent=2))
    else:
        rows = []
        for result in results:
            observed = ", ".join(f"{key}:{value}" for key, value in result.observed.items())
            rows.append(
                [
                    result.name,
                    result.attempts,
                    observed,
                    f"{result.sender_delta_paise:+d}",
                    "PASS" if result.passed else "FAIL",
                ]
            )
        print(_table(["Attack", "Tries", "Bank outcomes", "Sender delta (paise)", "Result"], rows))
        passed = sum(1 for result in results if result.passed)
        print()
        print(f"{passed}/{len(results)} attack scenarios passed.")
        print("A positive/negative sender delta is expected for attacks that include one legitimate payment;")
        print("it must be exactly one debit, never two.")
    return 0 if all(result.passed for result in results) else 1


def _cmd_simulate(args: argparse.Namespace) -> int:
    def progress(message: str, fraction: float) -> None:
        if not args.quiet:
            print(f"[{fraction * 100:5.1f}%] {message}", flush=True)

    summary = run_all_experiments(
        out_dir=args.out,
        charts_dir=args.charts,
        trials=args.trials,
        progress=progress,
    )
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0 if summary["attacks"]["passed"] == summary["attacks"]["total"] else 1

    print()
    print("MeshPay experiment summary")
    print("==========================")
    print(f"Seed: {summary['seed']}   trials per point: {summary['trials_per_point']}")
    print(
        f"Relay curve: {summary['relays']['best_success_rate'] * 100:.1f}% best success "
        f"up to {summary['relays']['max_relays']} relays"
    )
    print(
        f"Hop curve:   {summary['hops']['best_success_rate'] * 100:.1f}% best success "
        f"up to {summary['hops']['max_hops']} hops"
    )
    print(
        f"Attacks:     {summary['attacks']['passed']}/{summary['attacks']['total']} passed"
    )
    fraud = summary["fraud"]
    print(
        f"Fraud rules: precision {fraud['precision']:.3f}, recall {fraud['recall']:.3f}, "
        f"F1 {fraud['f1']:.3f}, AUC {fraud['auc']:.3f} at threshold {fraud['threshold']}"
    )
    print(
        f"Demo:        {summary['demo']['status']}, {summary['demo']['uploads']} upload(s), "
        f"{summary['demo']['duplicates']} duplicate(s), receipt verified={summary['demo']['receipt_verified']}"
    )
    print()
    print("Charts:")
    for name, path in summary["charts"].items():
        print(f"  {name}: {path}")
    print()
    print(f"Summary: {Path(args.out) / 'summary.json'}")
    return 0 if summary["attacks"]["passed"] == summary["attacks"]["total"] else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    bank = BankServer()
    bank.create_account(DEMO_SENDER, 500_000)
    bank.create_account(DEMO_RECEIVER, 0)
    bank.register_new_device(DEMO_SENDER)
    server = BankHTTPServer(bank, host=args.host, port=args.port).start()
    print(f"MeshPay mock bank listening on {server.url}")
    print(f"  GET  {server.url}/health")
    print(f"  GET  {server.url}/v1/bank-key")
    print(f"  GET  {server.url}/v1/bank-signing-key")
    print(f"  POST {server.url}/v1/payments")
    print(f"  Demo accounts: {DEMO_SENDER}, {DEMO_RECEIVER}")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            import time

            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping bank...")
    finally:
        server.stop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="meshpaysim",
        description="Offline UPI-style payments relayed through a simulated mesh.",
    )
    parser.add_argument("--version", action="version", version=f"MeshPay {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run the narrative payment demonstration")
    demo.add_argument("--seed", type=int, default=7, help="mesh randomness seed")
    demo.add_argument(
        "--http",
        action="store_true",
        help="run the bank as a localhost HTTP server and upload over HTTP",
    )
    demo.add_argument("--json", action="store_true", help="print machine-readable JSON")
    demo.set_defaults(func=_cmd_demo)

    attack = sub.add_parser("attack", help="run the attack suite")
    attack.add_argument("--json", action="store_true", help="print machine-readable JSON")
    attack.set_defaults(func=_cmd_attack)

    simulate = sub.add_parser("simulate", help="run experiments and generate charts")
    simulate.add_argument("--trials", type=int, default=60, help="trials per data point")
    simulate.add_argument("--out", default="results", help="results directory")
    simulate.add_argument("--charts", default="charts", help="chart output directory")
    simulate.add_argument("--quiet", action="store_true", help="suppress progress output")
    simulate.add_argument("--json", action="store_true", help="print the summary as JSON")
    simulate.set_defaults(func=_cmd_simulate)

    serve = sub.add_parser("serve", help="run the mock bank as a localhost HTTP server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.set_defaults(func=_cmd_serve)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
