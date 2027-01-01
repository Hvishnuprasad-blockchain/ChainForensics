import sqlite3
from contextlib import closing

import pytest

from cf_v2.anchor_queue import SignedAnchor
from cf_v2.flags import Flags, LoggingMode
from cf_v2.hash_chain import ChainHead, SQLiteHashChain
from cf_v2.hash_provider import HashProvider
from cf_v2.logging_strategy import EvidenceLogger, MerkleBatched, SizeBatched, Synchronous, TimeBatched, strategy_for
from cf_v2.merkle import MerkleTree
from cf_v2.migration import migrate_down, migrate_up
from cf_v2.verification import EvidenceVerifier


class ControlledStop(RuntimeError):
    pass


class Clock:
    now = 0

    def __call__(self):
        return self.now


class Ledger:
    identity = "logging-strategy-test"

    def __init__(self):
        self.operations = []
        self.prepared = []
        self.stop = None

    def pending_nonce(self):
        return len(self.operations)

    def prepare(self, operation, nonce):
        self.prepared.append(operation)
        nonce_bytes = nonce.to_bytes(8, "big")
        return SignedAnchor(nonce_bytes, nonce_bytes)

    def publish(self, transaction):
        if self.stop == "before_publish":
            raise ControlledStop
        nonce = int.from_bytes(transaction.raw, "big")
        assert nonce == len(self.operations)
        self.operations.append(self.prepared[nonce])
        if self.stop == "after_publish":
            raise ControlledStop

    def outcome(self, transaction, operation):
        nonce = int.from_bytes(transaction.transaction_hash, "big")
        if nonce >= len(self.operations):
            return None
        assert self.operations[nonce] == operation
        return True


@pytest.fixture
def setup(tmp_path):
    path = tmp_path / "stream.db"
    provider = HashProvider()
    migrate_up(path, provider)
    return path, provider, Ledger(), Clock()


@pytest.mark.parametrize("strategy,batches,roots", [
    (Synchronous(), [1, 2, 3, 4, 5], []),
    (TimeBatched(10), [1, 1, 2, 2, 3], []),
    (SizeBatched(2), [1, 1, 2, 2, 3], []),
    (MerkleBatched(2), [1, 1, 2, 2, 3], [2, 2, 1]),
])
def test_equivalent_evidence_and_final_batches(setup, tmp_path, strategy, batches, roots):
    path, provider, ledger, clock = setup
    logger = EvidenceLogger(path, provider, ledger, strategy, clock_ns=clock)
    reference = tmp_path / "reference.db"
    migrate_up(reference, provider)
    chain = SQLiteHashChain(reference, provider)
    records = []
    for index in range(5):
        clock.now = index * 5
        event_id = f"id-{index}"
        evidence = {"x": 7}
        actual = logger.log(event_id, evidence).record
        expected = chain.append({"event_id": event_id, "evidence": evidence}, expected_head=chain.head())
        assert actual == expected
        records.append(actual)
    logger.finish()
    logger.finish()
    commits = logger.commitments()
    assert [item.position for item in commits] == [1, 2, 3, 4, 5]
    assert [item.batch for item in commits] == batches
    assert all(item.state == "confirmed" for item in commits)
    assert [op.digest for op in ledger.operations if op.kind == "event"] == [record.digest for record in records]
    assert SQLiteHashChain(path, provider).verify(ChainHead(5, records[-1].digest))
    actual_roots = [op for op in ledger.operations if op.kind == "batch"]
    assert [op.leaf_count for op in actual_roots] == roots
    first = 0
    for operation in actual_roots:
        leaves = [record.evidence for record in records[first:first + operation.leaf_count]]
        tree = MerkleTree(leaves, provider)
        assert operation.digest == tree.root
        assert EvidenceVerifier(provider).verify_inclusion(
            {"event_id": f"id-{first}", "evidence": {"x": 7}}, tree.proof(0),
            expected_root=operation.digest, expected_index=0, expected_leaf_count=len(leaves),
        ).valid
        first += len(leaves)


def test_idle_timer_and_idempotency(setup):
    path, provider, ledger, clock = setup
    logger = EvidenceLogger(path, provider, ledger, TimeBatched(10), clock_ns=clock)
    first = logger.accept("event", 1)
    clock.now = 9
    logger.run_ready()
    assert logger.commitments()[0].state == "buffered"
    clock.now = 10
    logger.run_ready()
    assert logger.commitments()[0].flush_ns == 10
    assert logger.accept("event", 1).record == first.record
    with pytest.raises(ValueError, match="different evidence"):
        logger.accept("event", 2)
    logger.finish()
    assert logger.accept("event", 1).record == first.record
    with pytest.raises(ValueError, match="closed"):
        logger.accept("new", 2)


@pytest.mark.parametrize("boundary", ["before_publish", "after_publish"])
def test_existing_signed_operation_survives_restart(setup, boundary):
    path, provider, ledger, clock = setup
    strategy = MerkleBatched(2)
    logger = EvidenceLogger(path, provider, ledger, strategy, clock_ns=clock)
    logger.accept("a", 1)
    ledger.stop = boundary
    with pytest.raises(ControlledStop):
        logger.finish()
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT state, nonce FROM v2_anchor_queue ORDER BY id LIMIT 1").fetchone() == ("pending", 0)
    ledger.stop = None
    restart = EvidenceLogger(path, provider, ledger, strategy, clock_ns=clock)
    assert restart.accept("a", 1).record.position == 1
    restart.finish()
    assert [op.kind for op in ledger.operations] == ["event", "batch"]
    assert len(ledger.prepared) == 2
    assert restart.commitments()[0].state == "confirmed"


def test_interrupted_flush_keeps_previous_wal_acknowledgement(setup, monkeypatch):
    path, provider, ledger, clock = setup
    strategy = SizeBatched(2)
    logger = EvidenceLogger(path, provider, ledger, strategy, clock_ns=clock)
    assert logger.accept("first", 1).record.position == 1

    def crash(*args):
        raise ControlledStop

    monkeypatch.setattr(logger._queue, "_enqueue", crash)
    with pytest.raises(ControlledStop):
        logger.accept("second", 2)
    recovered = EvidenceLogger(path, provider, ledger, strategy, clock_ns=clock)
    assert [item.state for item in recovered.commitments()] == ["buffered"]
    assert recovered.accept("second", 2).record.position == 2
    recovered.finish()
    assert [item.state for item in recovered.commitments()] == ["confirmed", "confirmed"]


def test_flag_policy_and_additive_rollback(setup):
    path, provider, ledger, clock = setup
    assert EvidenceLogger.from_flags(path, ledger, flags=Flags()) is None
    assert strategy_for(LoggingMode.ON) == Synchronous()
    for mode, options in [(LoggingMode.OFF, {}), (LoggingMode.SYNCHRONOUS, {"batch_size": 2}),
                          (LoggingMode.TIME_BATCHED, {"interval_ns": 0}), (LoggingMode.SIZE_BATCHED, {}),
                          (LoggingMode.MERKLE_BATCHED, {"batch_size": True})]:
        with pytest.raises(ValueError):
            strategy_for(mode, **options)
    EvidenceLogger(path, provider, ledger, SizeBatched(2), clock_ns=clock).accept("id", 0)
    with pytest.raises(ValueError, match="durable stream configuration"):
        EvidenceLogger(path, provider, ledger, SizeBatched(3), clock_ns=clock)
    migrate_down(path)
    migrate_up(path, provider)
    assert EvidenceLogger(path, provider, ledger, Synchronous()).commitments() == ()
