"""Narrative demonstrations used by the CLI and the Streamlit dashboard."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .bank import BankResult, BankServer
from .bank_http import BankHTTPServer
from .client import HttpBankClient, InProcessBankClient
from .mesh import MeshNetwork, MeshRunResult, Node, chain_topology
from .packet import PaymentPayload, SealedEnvelope, seal_payment
from .util import b64d

SENDER_VPA = "asha@demo"
RECEIVER_VPA = "ravi@demo"
DEMO_AMOUNT = 25_000  # Rs 250
# A fixed afternoon clock keeps demo fraud flags and TTL checks reproducible.
DEMO_CLOCK_MS = int(datetime(2026, 12, 12, 14, 30, 0).timestamp() * 1000)


@dataclass
class DemoRun:
    payload: PaymentPayload
    envelope: SealedEnvelope
    mesh_result: MeshRunResult
    replay_result: BankResult
    bank: BankServer
    network: MeshNetwork
    sender_vpa: str
    receiver_vpa: str
    initial_sender: int
    initial_receiver: int
    transport: str = "in-process"

    @property
    def sender_balance(self) -> int:
        return self.bank.balance(self.sender_vpa)

    @property
    def receiver_balance(self) -> int:
        return self.bank.balance(self.receiver_vpa)

    def to_dict(self) -> dict[str, Any]:
        return {
            "transport": self.transport,
            "payload": self.payload.to_dict(),
            "envelope": {
                "version": self.envelope.version,
                "envelope_id": self.envelope.envelope_id,
                "wrapped_key_bytes": len(b64d(self.envelope.wrapped_key)),
                "ciphertext_bytes": len(b64d(self.envelope.ciphertext)),
                "hops_left": self.envelope.hops_left,
                "route": list(self.envelope.route),
                "ciphertext_preview": self.envelope.ciphertext[:48] + "...",
            },
            "mesh_result": self.mesh_result.to_dict(),
            "replay_result": self.replay_result.to_dict(),
            "balances": {
                "sender_initial_paise": self.initial_sender,
                "receiver_initial_paise": self.initial_receiver,
                "sender_final_paise": self.sender_balance,
                "receiver_final_paise": self.receiver_balance,
            },
            "bank": {
                "stats": self.bank.stats(),
                "ledger": self.bank.ledger,
                "audit": self.bank.audit,
            },
            "graph": self.network.graph(),
        }


def _demo_network(client: InProcessBankClient | HttpBankClient, seed: int) -> tuple[MeshNetwork, str, str]:
    network, sender_id, receiver_id = chain_topology(
        8,
        client,
        online_fraction=0.0,
        seed=seed,
        spacing=24.0,
        radio_range=28.0,
        link_loss=0.0,
        upload_prob=1.0,
        clock=lambda: DEMO_CLOCK_MS,
    )
    # Two online relays, deliberately not the first hop: the payment must
    # travel through several strangers before reaching the internet.
    network.nodes["relay-04"].online = True
    network.nodes["relay-07"].online = True
    # Continue after the first approval so the second online relay can produce
    # a duplicate.  The bank must absorb it.
    network.stop_on_success = False
    return network, sender_id, receiver_id


def _seed_bank(bank: BankServer, *, opener: int = 500_000):
    bank.create_account(SENDER_VPA, opener)
    bank.create_account(RECEIVER_VPA, 0)
    sender_key = bank.register_new_device(SENDER_VPA)
    return sender_key


def run_demo(*, seed: int = 7, verbose: bool = True) -> DemoRun:
    bank = BankServer(clock=lambda: DEMO_CLOCK_MS)
    sender_key = _seed_bank(bank)
    client = InProcessBankClient(bank)
    network, sender_id, receiver_id = _demo_network(client, seed)

    payload = PaymentPayload.create(
        SENDER_VPA,
        RECEIVER_VPA,
        DEMO_AMOUNT,
        ttl_seconds=120,
        created_at_ms=DEMO_CLOCK_MS,
        memo="coffee after the concert",
    )
    envelope = seal_payment(payload, sender_key, bank.encryption_public_key)
    result = network.run(sender_id, envelope, receiver_id=receiver_id, max_ticks=20)
    replay = bank.submit(envelope)

    run = DemoRun(
        payload=payload,
        envelope=envelope,
        mesh_result=result,
        replay_result=replay,
        bank=bank,
        network=network,
        sender_vpa=SENDER_VPA,
        receiver_vpa=RECEIVER_VPA,
        initial_sender=500_000,
        initial_receiver=0,
        transport="in-process",
    )
    if verbose:
        _print_demo(run)
    return run


def run_custom_demo(
    *,
    relays: int = 8,
    online_fraction: float = 0.4,
    seed: int = 7,
    amount: int = DEMO_AMOUNT,
    verbose: bool = False,
) -> DemoRun:
    """Dashboard-friendly demo with adjustable chain length and connectivity."""
    opener = max(500_000, amount * 5)
    bank = BankServer(clock=lambda: DEMO_CLOCK_MS)
    sender_key = _seed_bank(bank, opener=opener)
    client = InProcessBankClient(bank)
    network, sender_id, receiver_id = chain_topology(
        relays,
        client,
        online_fraction=online_fraction,
        seed=seed,
        spacing=24.0,
        radio_range=28.0,
        link_loss=0.0,
        upload_prob=1.0,
        clock=lambda: DEMO_CLOCK_MS,
    )
    network.stop_on_success = False
    payload = PaymentPayload.create(
        SENDER_VPA,
        RECEIVER_VPA,
        amount,
        ttl_seconds=120,
        created_at_ms=DEMO_CLOCK_MS,
        memo="dashboard demo payment",
    )
    envelope = seal_payment(payload, sender_key, bank.encryption_public_key)
    result = network.run(
        sender_id,
        envelope,
        receiver_id=receiver_id,
        max_ticks=max(20, relays + 10),
    )
    replay = bank.submit(envelope)
    run = DemoRun(
        payload=payload,
        envelope=envelope,
        mesh_result=result,
        replay_result=replay,
        bank=bank,
        network=network,
        sender_vpa=SENDER_VPA,
        receiver_vpa=RECEIVER_VPA,
        initial_sender=opener,
        initial_receiver=0,
        transport="in-process",
    )
    if verbose:
        _print_demo(run)
    return run


def run_http_demo(*, seed: int = 11, verbose: bool = True) -> DemoRun:
    bank = BankServer(clock=lambda: DEMO_CLOCK_MS)
    sender_key = _seed_bank(bank)
    with BankHTTPServer(bank) as server:
        client = HttpBankClient(server.url)
        network, sender_id, receiver_id = _demo_network(client, seed)
        payload = PaymentPayload.create(
            SENDER_VPA,
            RECEIVER_VPA,
            DEMO_AMOUNT,
            ttl_seconds=120,
            created_at_ms=DEMO_CLOCK_MS,
            memo="paid over localhost HTTP",
        )
        envelope = seal_payment(payload, sender_key, client.encryption_public_key())
        result = network.run(sender_id, envelope, receiver_id=receiver_id, max_ticks=20)
        replay = bank.submit(envelope)
        run = DemoRun(
            payload=payload,
            envelope=envelope,
            mesh_result=result,
            replay_result=replay,
            bank=bank,
            network=network,
            sender_vpa=SENDER_VPA,
            receiver_vpa=RECEIVER_VPA,
            initial_sender=500_000,
            initial_receiver=0,
            transport=f"http ({server.url})",
        )
    if verbose:
        _print_demo(run)
    return run


def _rule(title: str) -> None:
    print()
    print(title)
    print("-" * len(title))


def _print_demo(run: DemoRun) -> None:
    _rule("1. Sender creates and seals the packet")
    print(f"  Sender (offline): {run.sender_vpa}")
    print(f"  Receiver:         {run.receiver_vpa}")
    print(f"  Amount:           Rs {run.payload.amount_paise / 100:,.2f} ({run.payload.amount_paise} paise)")
    print(f"  Packet ID:        {run.payload.packet_id}")
    print(f"  Nonce:            {run.payload.nonce[:16]}...")
    print(f"  TTL:              {(run.payload.expires_at_ms - run.payload.created_at_ms) / 1000:.0f} seconds")
    print(f"  Envelope ID:      {run.envelope.envelope_id[:24]}...")
    print(
        f"  Ciphertext:       {len(b64d(run.envelope.ciphertext))} bytes "
        f"(AES-256-GCM), key wrapped with RSA-OAEP"
    )
    print("  A relay can see the envelope, but not the sender, receiver, amount or nonce.")

    _rule("2. Mesh delivery")
    for event in run.mesh_result.events:
        if event["event"] == "forward":
            print(f"  tick {event['tick']:>2}: {event['from']} -> {event['to']} (hops left {event['hops_left']})")
        elif event["event"] == "upload":
            print(
                f"  tick {event['tick']:>2}: {event['node']} uploads to bank "
                f"-> {event['status']} (hops observed {event['observed_hops']})"
            )
        elif event["event"] == "drop":
            print(f"  tick {event['tick']:>2}: link {event['from']} -> {event['to']} dropped")
    if not run.mesh_result.approved:
        print("  No online node reached the bank within the hop budget.")
        return

    _rule("3. Bank result")
    result = run.mesh_result.bank_result
    assert result is not None
    print(f"  Status:           {result.status}")
    print(f"  Message:          {result.message}")
    print(f"  Delivery path:    {' -> '.join(run.mesh_result.path)}")
    print(f"  Receipt path:     {' -> '.join(run.mesh_result.receipt_path)}")
    print(f"  Uploads:          {run.mesh_result.uploads} (duplicates absorbed: {run.mesh_result.duplicates})")
    print(f"  Ticks:            {run.mesh_result.delivery_ticks} to bank, {run.mesh_result.receipt_ticks} back")
    print(f"  Receipt verified: {run.mesh_result.receipt_verified} (RSA-PSS)")
    print(f"  Fraud score:      {result.risk_score}/100 ({result.risk_band})")
    if result.risk_flags:
        print(f"  Risk flags:       {', '.join(result.risk_flags)}")
    print(
        f"  Balances:         sender Rs {run.initial_sender / 100:,.2f} -> "
        f"Rs {run.sender_balance / 100:,.2f}; receiver Rs {run.initial_receiver / 100:,.2f} -> "
        f"Rs {run.receiver_balance / 100:,.2f}"
    )

    _rule("4. Replay the captured envelope")
    print(f"  Status:           {run.replay_result.status}")
    print(f"  Original outcome: {run.replay_result.original_status}")
    print("  The ledger did not move a second time.")

    _rule("5. Summary")
    print(f"  Transport:        {run.transport}")
    print("  Exactly-once settlement, authenticated sender, encrypted payload, signed receipt.")
