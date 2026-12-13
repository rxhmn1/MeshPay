from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from meshpaysim.config import SUCCESS_STATUSES, Status
from tests.conftest import make_packet


def test_fifty_simultaneous_copies_charge_once(funded_bank):
    bank, key = funded_bank
    _, envelope = make_packet(bank, key)
    workers = 50
    barrier = threading.Barrier(workers)

    def deliver(_: int):
        barrier.wait(timeout=10)
        return bank.submit(envelope)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(deliver, range(workers)))

    statuses = [result.status for result in results]
    assert statuses.count(Status.APPROVED) == 1
    assert statuses.count(Status.DUPLICATE) == workers - 1
    assert bank.balance("asha@demo") == 1_000_000 - 50_000
    assert bank.balance("ravi@demo") == 50_000
    assert len(bank.ledger) == 1


def test_concurrent_distinct_packets_all_settle(funded_bank):
    bank, key = funded_bank
    envelopes = [make_packet(bank, key)[1] for _ in range(20)]
    barrier = threading.Barrier(len(envelopes))

    def deliver(envelope):
        barrier.wait(timeout=10)
        return bank.submit(envelope)

    with ThreadPoolExecutor(max_workers=len(envelopes)) as pool:
        results = list(pool.map(deliver, envelopes))

    assert all(result.status in SUCCESS_STATUSES for result in results)
    assert len(bank.ledger) == len(envelopes)
    assert bank.balance("asha@demo") == 1_000_000 - 20 * 50_000
