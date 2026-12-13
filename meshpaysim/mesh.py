"""Discrete-time mesh network with epidemic store-and-forward routing.

A tick is one opportunity for every node holding a packet to (a) upload it if
the node is online, and (b) hand a copy to each neighbour in radio range.  The
sender is offline by construction; at least one online node somewhere in the
connected component must eventually upload the envelope.

Routing is intentionally simple flooding with a per-node ``seen`` set and a hop
limit.  Flooding is a good fit for the demo because it naturally produces the
duplicate deliveries that the bank's idempotency layer must absorb.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field, replace
from typing import Any, Callable

from .bank import BankResult
from .client import BankClient
from .config import DEFAULT_MAX_HOPS, Status
from .packet import SealedEnvelope
from .util import now_ms


@dataclass
class Node:
    node_id: str
    x: float
    y: float
    online: bool = False
    radio_range: float = 26.0
    kind: str = "relay"  # sender | receiver | relay
    seen: set[str] = field(default_factory=set, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "x": round(self.x, 2),
            "y": round(self.y, 2),
            "online": self.online,
            "radio_range": self.radio_range,
            "kind": self.kind,
        }


@dataclass(frozen=True)
class MeshRunResult:
    status: str
    approved: bool
    delivery_ticks: int | None
    total_ticks: int | None
    uploads: int
    duplicates: int
    forwardings: int
    path: tuple[str, ...]
    receipt_path: tuple[str, ...]
    receipt_verified: bool
    receipt_ticks: int | None
    envelope_id: str
    bank_result: BankResult | None
    nodes_visited: int
    events: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "approved": self.approved,
            "delivery_ticks": self.delivery_ticks,
            "total_ticks": self.total_ticks,
            "uploads": self.uploads,
            "duplicates": self.duplicates,
            "forwardings": self.forwardings,
            "path": list(self.path),
            "receipt_path": list(self.receipt_path),
            "receipt_verified": self.receipt_verified,
            "receipt_ticks": self.receipt_ticks,
            "envelope_id": self.envelope_id,
            "nodes_visited": self.nodes_visited,
            "bank_result": self.bank_result.to_dict() if self.bank_result else None,
            "events": list(self.events),
        }


class MeshNetwork:
    def __init__(
        self,
        nodes: list[Node],
        client: BankClient,
        *,
        link_loss: float = 0.0,
        upload_prob: float = 1.0,
        seed: int = 1,
        stop_on_success: bool = True,
        clock: Callable[[], int] | None = None,
    ) -> None:
        if not 0.0 <= link_loss < 1.0:
            raise ValueError("link_loss must be in [0, 1)")
        if not 0.0 <= upload_prob <= 1.0:
            raise ValueError("upload_prob must be in [0, 1]")
        ids = [node.node_id for node in nodes]
        if len(ids) != len(set(ids)):
            raise ValueError("node IDs must be unique")
        self.nodes = {node.node_id: node for node in nodes}
        self.client = client
        self.link_loss = link_loss
        self.upload_prob = upload_prob
        self.stop_on_success = stop_on_success
        self.clock = clock or now_ms
        self.rng = random.Random(seed)
        self._neighbors = {
            node.node_id: self._compute_neighbors(node) for node in nodes
        }

    def _compute_neighbors(self, node: Node) -> tuple[str, ...]:
        neighbors: list[str] = []
        for other in self.nodes.values():
            if other.node_id == node.node_id:
                continue
            distance = math.hypot(node.x - other.x, node.y - other.y)
            if distance <= node.radio_range and distance <= other.radio_range:
                neighbors.append(other.node_id)
        return tuple(sorted(neighbors))

    def neighbors(self, node_id: str) -> tuple[str, ...]:
        return self._neighbors[node_id]

    def graph(self) -> dict[str, Any]:
        edges = []
        seen: set[tuple[str, str]] = set()
        for node_id, neighbors in self._neighbors.items():
            for neighbor in neighbors:
                key = tuple(sorted((node_id, neighbor)))
                if key not in seen:
                    seen.add(key)
                    edges.append({"source": key[0], "target": key[1]})
        return {
            "nodes": [node.to_dict() for node in self.nodes.values()],
            "edges": edges,
        }

    def run(
        self,
        sender_id: str,
        envelope: SealedEnvelope,
        *,
        receiver_id: str | None = None,
        max_ticks: int = 40,
    ) -> MeshRunResult:
        if sender_id not in self.nodes:
            raise ValueError(f"unknown sender node: {sender_id}")
        if receiver_id is not None and receiver_id not in self.nodes:
            raise ValueError(f"unknown receiver node: {receiver_id}")

        envelope_id = envelope.envelope_id
        events: list[dict[str, Any]] = []
        seen = {node_id: set() for node_id in self.nodes}
        seen[sender_id].add(envelope_id)
        inbox: dict[str, list[SealedEnvelope]] = {node_id: [] for node_id in self.nodes}
        visited: set[str] = {sender_id}

        uploads = 0
        duplicates = 0
        forwardings = 0
        success_result: BankResult | None = None
        success_env: SealedEnvelope | None = None
        success_node: str | None = None
        success_tick: int | None = None
        last_status: str | None = None

        def record_upload(node_id: str, env: SealedEnvelope, tick: int) -> BankResult | None:
            nonlocal uploads, duplicates, success_result, success_env, success_node, success_tick, last_status
            uploads += 1
            observed_hops = 0 if node_id == sender_id else len(env.route) + 1
            try:
                result = self.client.submit(env, observed_hops=observed_hops)
            except Exception as exc:  # noqa: BLE001 - network failure is expected
                events.append(
                    {
                        "tick": tick,
                        "event": "upload_error",
                        "node": node_id,
                        "error": type(exc).__name__,
                    }
                )
                return None
            last_status = result.status
            events.append(
                {
                    "tick": tick,
                    "event": "upload",
                    "node": node_id,
                    "status": result.status,
                    "observed_hops": observed_hops,
                    "risk_score": result.risk_score,
                }
            )
            if result.status == Status.DUPLICATE:
                duplicates += 1
            if result.approved and success_result is None:
                success_result = result
                success_env = env
                success_node = node_id
                success_tick = tick
                events.append(
                    {
                        "tick": tick,
                        "event": "approved",
                        "node": node_id,
                        "status": result.status,
                    }
                )
            return result

        # The sender may itself have internet (not the intended scenario, but
        # useful for a baseline experiment).
        if self.nodes[sender_id].online and self.rng.random() < self.upload_prob:
            record_upload(sender_id, envelope, 0)

        if not (success_result is not None and self.stop_on_success):
            forwardings += self._broadcast(
                sender_id,
                envelope,
                tick=0,
                seen=seen,
                inbox=inbox,
                events=events,
                visited=visited,
                origin=True,
            )

        tick = 0
        if not (success_result is not None and self.stop_on_success):
            for tick in range(1, max_ticks + 1):
                active = [node_id for node_id in sorted(inbox) if inbox[node_id]]
                if not active:
                    tick -= 1
                    break
                copies = {node_id: inbox[node_id][0] for node_id in active}
                for node_id in active:
                    inbox[node_id].clear()
                    visited.add(node_id)

                # Upload phase: every online holder independently tries once.
                # This is deliberate: multiple relays reaching the internet at
                # the same time must be absorbed by idempotency at the bank.
                for node_id in active:
                    node = self.nodes[node_id]
                    if node.online and self.rng.random() < self.upload_prob:
                        record_upload(node_id, copies[node_id], tick)

                if success_result is not None and self.stop_on_success:
                    break

                # Store-and-forward phase.  A relay with zero hops left can
                # still upload, but cannot pass the packet onward.
                for node_id in active:
                    env = copies[node_id]
                    if env.hops_left <= 0:
                        continue
                    forwardings += self._broadcast(
                        node_id,
                        env,
                        tick=tick,
                        seen=seen,
                        inbox=inbox,
                        events=events,
                        visited=visited,
                        origin=False,
                    )
        else:
            tick = 0

        path: tuple[str, ...] = ()
        receipt_path: tuple[str, ...] = ()
        receipt_ticks: int | None = None
        receipt_verified = False
        if success_result is not None and success_env is not None and success_node is not None:
            if success_node == sender_id:
                path = (sender_id,)
            else:
                path = (sender_id, *success_env.route, success_node)
            receipt_path = tuple(reversed(path))
            receipt_ticks = max(0, len(path) - 1)
            verify = getattr(self.client, "verify_receipt", None)
            if verify is not None and success_result.receipt is not None:
                try:
                    receipt_verified = bool(verify(success_result.receipt))
                except Exception:  # noqa: BLE001
                    receipt_verified = False

        if success_result is not None:
            status = success_result.status
            total_ticks = (success_tick or 0) + (receipt_ticks or 0)
        elif uploads:
            status = last_status or "NO_RESULT"
            total_ticks = None
        else:
            status = "NO_ROUTE"
            total_ticks = None

        return MeshRunResult(
            status=status,
            approved=success_result is not None,
            delivery_ticks=success_tick,
            total_ticks=total_ticks,
            uploads=uploads,
            duplicates=duplicates,
            forwardings=forwardings,
            path=path,
            receipt_path=receipt_path,
            receipt_verified=receipt_verified,
            receipt_ticks=receipt_ticks,
            envelope_id=envelope_id,
            bank_result=success_result,
            nodes_visited=len(visited),
            events=tuple(events),
        )

    def _broadcast(
        self,
        from_id: str,
        envelope: SealedEnvelope,
        *,
        tick: int,
        seen: dict[str, set[str]],
        inbox: dict[str, list[SealedEnvelope]],
        events: list[dict[str, Any]],
        visited: set[str],
        origin: bool,
    ) -> int:
        if envelope.hops_left <= 0:
            return 0
        count = 0
        envelope_id = envelope.envelope_id
        for neighbor_id in self._neighbors[from_id]:
            if envelope_id in seen[neighbor_id]:
                continue
            if self.rng.random() < self.link_loss:
                events.append(
                    {
                        "tick": tick,
                        "event": "drop",
                        "from": from_id,
                        "to": neighbor_id,
                    }
                )
                continue
            route = envelope.route if origin else envelope.route + (from_id,)
            forwarded = replace(
                envelope,
                hops_left=envelope.hops_left - 1,
                route=route,
            )
            if forwarded.is_stale(at_ms=self.clock()):
                continue
            seen[neighbor_id].add(envelope_id)
            inbox[neighbor_id].append(forwarded)
            visited.add(neighbor_id)
            count += 1
            events.append(
                {
                    "tick": tick,
                    "event": "forward",
                    "from": from_id,
                    "to": neighbor_id,
                    "hops_left": forwarded.hops_left,
                }
            )
        return count


# ---------------------------------------------------------------- topologies
def random_topology(
    num_relays: int,
    client: BankClient,
    *,
    online_fraction: float = 0.3,
    seed: int = 1,
    width: float = 120.0,
    height: float = 60.0,
    radio_range: float = 26.0,
    link_loss: float = 0.0,
    upload_prob: float = 1.0,
    sender_online: bool = False,
    receiver_online: bool = False,
    clock: Callable[[], int] | None = None,
) -> tuple[MeshNetwork, str, str]:
    """Sender on the left, receiver on the right, relays scattered between."""
    if num_relays < 0:
        raise ValueError("num_relays cannot be negative")
    if not 0.0 <= online_fraction <= 1.0:
        raise ValueError("online_fraction must be in [0, 1]")
    rng = random.Random(seed)
    sender_id = "sender"
    receiver_id = "receiver"
    nodes = [
        Node(sender_id, 0.0, height / 2, online=sender_online, radio_range=radio_range, kind="sender"),
        Node(receiver_id, width, height / 2, online=receiver_online, radio_range=radio_range, kind="receiver"),
    ]
    for index in range(num_relays):
        nodes.append(
            Node(
                f"relay-{index + 1:02d}",
                rng.uniform(0.0, width),
                rng.uniform(0.0, height),
                online=rng.random() < online_fraction,
                radio_range=radio_range,
                kind="relay",
            )
        )
    return (
        MeshNetwork(
            nodes,
            client,
            link_loss=link_loss,
            upload_prob=upload_prob,
            seed=seed + 10_000,
            clock=clock,
        ),
        sender_id,
        receiver_id,
    )


def chain_topology(
    num_relays: int,
    client: BankClient,
    *,
    online_fraction: float = 0.3,
    seed: int = 1,
    spacing: float = 24.0,
    radio_range: float = 28.0,
    link_loss: float = 0.0,
    upload_prob: float = 1.0,
    clock: Callable[[], int] | None = None,
) -> tuple[MeshNetwork, str, str]:
    """A line of relays, useful for measuring success versus hop depth."""
    rng = random.Random(seed)
    sender_id = "sender"
    receiver_id = "receiver"
    nodes = [
        Node(sender_id, 0.0, 0.0, online=False, radio_range=radio_range, kind="sender")
    ]
    for index in range(num_relays):
        nodes.append(
            Node(
                f"relay-{index + 1:02d}",
                (index + 1) * spacing,
                0.0,
                online=rng.random() < online_fraction,
                radio_range=radio_range,
                kind="relay",
            )
        )
    nodes.append(
        Node(
            receiver_id,
            (num_relays + 1) * spacing,
            0.0,
            online=False,
            radio_range=radio_range,
            kind="receiver",
        )
    )
    return (
        MeshNetwork(
            nodes,
            client,
            link_loss=link_loss,
            upload_prob=upload_prob,
            seed=seed + 20_000,
            clock=clock,
        ),
        sender_id,
        receiver_id,
    )
