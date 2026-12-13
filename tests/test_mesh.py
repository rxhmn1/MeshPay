from __future__ import annotations

from meshpaysim.config import Status
from meshpaysim.mesh import chain_topology, random_topology
from tests.conftest import make_packet


def _chain(client, *, relays=4, online=(), stop_on_success=False, fixed_now=0):
    network, sender_id, receiver_id = chain_topology(
        relays,
        client,
        online_fraction=0.0,
        seed=1,
        spacing=24.0,
        radio_range=28.0,
        link_loss=0.0,
        upload_prob=1.0,
        clock=lambda: fixed_now,
    )
    network.stop_on_success = stop_on_success
    for index in online:
        network.nodes[f"relay-{index:02d}"].online = True
    return network, sender_id, receiver_id


def test_multi_hop_payment_and_duplicate_absorption(funded_bank, client, fixed_now):
    bank, key = funded_bank
    network, sender_id, receiver_id = _chain(
        client, relays=4, online=(2, 4), stop_on_success=False, fixed_now=fixed_now
    )
    payload, envelope = make_packet(bank, key)
    result = network.run(sender_id, envelope, receiver_id=receiver_id, max_ticks=20)

    assert result.approved
    assert result.status == Status.APPROVED
    assert result.path == ("sender", "relay-01", "relay-02")
    assert result.uploads == 2
    assert result.duplicates == 1
    assert result.receipt_verified
    assert result.receipt_ticks == 2
    assert bank.balance("ravi@demo") == 50_000
    assert len(bank.ledger) == 1
    assert payload.packet_id == result.bank_result.packet_id


def test_no_online_relay_means_no_route(funded_bank, client, fixed_now):
    bank, key = funded_bank
    network, sender_id, receiver_id = _chain(client, relays=4, online=(), fixed_now=fixed_now)
    _, envelope = make_packet(bank, key)
    result = network.run(sender_id, envelope, receiver_id=receiver_id)
    assert not result.approved
    assert result.status == "NO_ROUTE"
    assert result.uploads == 0
    assert bank.ledger == []


def test_hop_limit_stops_forwarding(funded_bank, client, fixed_now):
    bank, key = funded_bank
    network, sender_id, receiver_id = _chain(
        client, relays=4, online=(3,), fixed_now=fixed_now
    )
    payload, _ = make_packet(bank, key)
    # Seal with only one hop so relay-01 can receive but cannot forward.
    from meshpaysim.packet import seal_payment

    limited = seal_payment(
        payload, key, bank.encryption_public_key, max_hops=1
    )
    result = network.run(sender_id, limited, receiver_id=receiver_id)
    assert not result.approved
    assert result.status == "NO_ROUTE"


def test_first_relay_can_upload_before_hop_limit(funded_bank, client, fixed_now):
    bank, key = funded_bank
    network, sender_id, receiver_id = _chain(
        client, relays=4, online=(1,), fixed_now=fixed_now
    )
    _, envelope = make_packet(bank, key)
    result = network.run(sender_id, envelope, receiver_id=receiver_id)
    assert result.approved
    assert result.path == ("sender", "relay-01")


def test_stop_on_success_returns_after_first_upload(funded_bank, client, fixed_now):
    bank, key = funded_bank
    network, sender_id, receiver_id = _chain(
        client, relays=4, online=(1, 2), stop_on_success=True, fixed_now=fixed_now
    )
    _, envelope = make_packet(bank, key)
    result = network.run(sender_id, envelope, receiver_id=receiver_id)
    assert result.approved
    assert result.uploads == 1
    assert result.duplicates == 0


def test_online_sender_baseline(funded_bank, client, fixed_now):
    bank, key = funded_bank
    network, sender_id, receiver_id = _chain(client, relays=2, fixed_now=fixed_now)
    network.nodes[sender_id].online = True
    _, envelope = make_packet(bank, key)
    result = network.run(sender_id, envelope, receiver_id=receiver_id)
    assert result.approved
    assert result.delivery_ticks == 0
    assert result.path == ("sender",)
    assert result.receipt_ticks == 0


def test_random_topology_delivers_with_dense_online_population(
    funded_bank, client, fixed_now
):
    bank, key = funded_bank
    network, sender_id, receiver_id = random_topology(
        40,
        client,
        online_fraction=0.8,
        seed=7,
        link_loss=0.0,
        upload_prob=1.0,
        clock=lambda: fixed_now,
    )
    _, envelope = make_packet(bank, key)
    result = network.run(sender_id, envelope, receiver_id=receiver_id)
    assert result.approved
    assert result.receipt_verified
    graph = network.graph()
    assert len(graph["nodes"]) == 42
    assert graph["edges"]


def test_graph_has_sender_and_receiver_kinds(client, fixed_now):
    network, sender_id, receiver_id = _chain(client, relays=2, fixed_now=fixed_now)
    graph = network.graph()
    kinds = {node["node_id"]: node["kind"] for node in graph["nodes"]}
    assert kinds[sender_id] == "sender"
    assert kinds[receiver_id] == "receiver"
