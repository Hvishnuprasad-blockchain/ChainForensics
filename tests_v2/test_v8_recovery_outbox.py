import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from cf_v2.hash_provider import HashProvider
from cf_v2.recovery_evidence import Recurrence
from cf_v2.recovery_outbox import ChainUnavailable, ChainView, ConfirmationOutbox, Receipt, Transaction
from cf_v2.recovery_verifier import EnhancedRecoveryVerifier
from tests_v2.test_v8_recovery_evidence import ROLES, T0, action, authority, bundle, signed, tag
from tests_v2.test_v8_recovery_verifier import Clock, SAMPLES, finish


class Chain:
    binding = {"chain": "disposable", "registry": "fixture", "signer": "fixture-writer"}

    def __init__(self):
        self.view = ChainView("clear", 10, 0, 0, True, 100)
        self.sent = []
        self.fail_read = False
        self.failure = None
        self.auto_include = True

    def reconcile(self, attempt, evidence, transactions, prior):
        if self.fail_read:
            raise ChainUnavailable()
        return self.view

    def prepare(self, attempt, evidence, nonce, fee):
        return Transaction(tag(attempt, evidence, nonce, fee), b"fixture bytes", nonce, fee)

    def publish(self, tx, attempt):
        self.sent.append(tx)
        if self.auto_include:
            receipt = Receipt(tx.hash, 10, tag("block"), 0)
            self.view = replace(self.view, state="included", receipt=receipt, latest_nonce=tx.nonce + 1,
                                pending_nonce=tx.nonce + 1)
        if self.failure:
            raise self.failure()


def setup(tmp_path, *, enabled=True, bind=True):
    clock, chain = Clock(), Chain()
    enrollment = authority(overrides={role: {"valid_until_ms": T0 + 900_000} for role in ROLES})
    verifier = EnhancedRecoveryVerifier(tmp_path / "recovery.sqlite3", HashProvider(), enrollment, clock_ms=clock)
    outbox = ConfirmationOutbox(verifier, chain, enabled=enabled) if bind else None
    if outbox:
        outbox.set_mode("normal")
    return verifier, clock, chain, outbox


def state(verifier, attempt):
    with verifier._read() as db:
        row = db.execute("SELECT * FROM v8_confirmation_outbox WHERE attempt=?", (attempt,)).fetchone()
        return dict(row) if row else None


def tick(outbox, clock, step=2_000):
    clock.now += step
    return outbox.step()


def recurrence(verifier, clock, admission):
    return verifier.link_recurrence(signed(Recurrence, "recurrence", target=admission.target, observed_ms=clock.now,
                                           evidence=tag("recurrence"), origin=tag("recurrence-origin")))


def test_atomic_candidate_trigger_witness_and_restart(tmp_path, monkeypatch):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    for number, offset in enumerate(SAMPLES[:2]):
        clock.now = T0 + offset
        assert verifier.complete(verifier.claim(), bundle(admission, number, clock.now))
    clock.now = T0 + SAMPLES[2]
    claim = verifier.claim()
    finalize = verifier._finalize

    def interruption(db, item, now):
        finalize(db, item, now)
        raise RuntimeError("cut before commit")

    monkeypatch.setattr(verifier, "_finalize", interruption)
    with pytest.raises(RuntimeError, match="cut before commit"):
        verifier.complete(claim, bundle(admission, 2, clock.now))
    assert state(verifier, attempt) is None
    assert verifier.get(attempt)["checks"][2]["status"] == "staged" and not chain.sent
    restarted = EnhancedRecoveryVerifier(verifier.path, HashProvider(), authority(), clock_ms=clock)
    assert restarted.claim() is None
    assert state(restarted, attempt)["status"] == "awaiting_witness"
    assert not outbox.step()
    assert restarted.claim() is None
    assert state(restarted, attempt)["status"] == "queued"
    assert restarted.admit(admission) == attempt
    with verifier._read() as db:
        assert db.execute("SELECT COUNT(*) FROM v8_confirmation_outbox").fetchone()[0] == 1


def test_ambiguous_outage_recovery_and_late_recurrence(tmp_path):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    assert outbox.step() and state(verifier, attempt)["status"] == "prepared"
    chain.failure = ChainUnavailable
    assert tick(outbox, clock) and state(verifier, attempt)["status"] == "ambiguous"
    assert len(chain.sent) == 1 and recurrence(verifier, clock, admission)
    chain.fail_read = True
    assert tick(outbox, clock) and state(verifier, attempt)["reason"] == "rpc_unavailable"
    chain.fail_read = False
    assert tick(outbox, clock) and state(verifier, attempt)["status"] == "included"
    chain.view = replace(chain.view, height=12, prior_canonical=True)
    assert tick(outbox, clock) and state(verifier, attempt)["status"] == "finalized"
    assert len(chain.sent) == 1


def test_recurrence_in_gap_between_intent_and_send(tmp_path, monkeypatch):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    assert outbox.step()
    publish = outbox._publish

    def competing_event(*args):
        assert recurrence(verifier, clock, admission)
        publish(*args)

    monkeypatch.setattr(outbox, "_publish", competing_event)
    assert tick(outbox, clock)
    assert not chain.sent and state(verifier, attempt)["reason"] == "recurrence"


def test_crash_after_send_and_fenced_concurrency(tmp_path):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: outbox.step(), range(2))) == [False, True]
    chain.failure = RuntimeError
    with pytest.raises(RuntimeError):
        tick(outbox, clock)
    assert state(verifier, attempt)["status"] == "sending" and len(chain.sent) == 1
    restarted = ConfirmationOutbox(verifier, chain, enabled=True)
    assert not tick(restarted, clock)
    assert tick(restarted, clock, 31_000)
    assert state(verifier, attempt)["status"] == "included" and len(chain.sent) == 1


@pytest.mark.parametrize("deep", [False, True])
def test_reorganization_and_history(tmp_path, deep):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    outbox.step()
    tick(outbox, clock)
    tick(outbox, clock)
    chain.view = replace(chain.view, height=12, prior_canonical=True)
    tick(outbox, clock)
    assert state(verifier, attempt)["status"] == "finalized"
    chain.auto_include = False
    chain.view = ChainView("clear", 44 if deep else 12, 0, 0, True, 100, prior_canonical=False)
    tick(outbox, clock)
    assert len(chain.sent) == (1 if deep else 2)
    with verifier._read() as db:
        reasons = {row[0] for row in db.execute("SELECT reason FROM v8_confirmation_observation")}
    assert "finalized" in reasons
    assert ("deep_reorganization" if deep else "orphaned_receipt") in reasons


def test_mode_revocation_pinning_and_ineligible_attempts(tmp_path):
    verifier, clock, chain, outbox = setup(tmp_path, enabled=False)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    assert outbox.step() and state(verifier, attempt)["reason"] == "disabled"
    outbox.set_mode("drain")
    assert verifier.admit(action(action_id="during-drain")) is None
    assert tick(outbox, clock) and state(verifier, attempt)["status"] == "prepared"
    outbox.set_mode("hold")
    assert tick(outbox, clock) and state(verifier, attempt)["reason"] == "security_hold"
    revoked = EnhancedRecoveryVerifier(verifier.path, HashProvider(), authority(overrides={"sensor": {"revoked_ms": clock.now}}),
                                        clock_ms=clock)
    worker = ConfirmationOutbox(revoked, chain)
    worker.set_mode("drain")
    assert tick(worker, clock) and state(verifier, attempt)["reason"] == "authorization_unavailable"
    assert not chain.sent
    other = Chain()
    other.binding = {"chain": "different"}
    with pytest.raises(ValueError, match="pinned"):
        ConfirmationOutbox(verifier, other)


def test_fee_replacement_and_conflicting_nonce(tmp_path):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    chain.auto_include = False
    outbox.step()
    tick(outbox, clock)
    first, = chain.sent
    chain.view = ChainView("pending", 10, 0, 1, True, 100, pending_hash=first.hash)
    tick(outbox, clock, 60_000)
    assert state(verifier, attempt)["reason"] == "fee_replacement_prepared"
    tick(outbox, clock)
    assert len(chain.sent) == 2
    replacement = chain.sent[-1]
    assert replacement.nonce == first.nonce and replacement.fee > first.fee
    chain.view = ChainView("nonce_conflict", 10, 1, 1, True, 100)
    tick(outbox, clock)
    assert state(verifier, attempt)["reason"] == "nonce_conflict"
    assert len(chain.sent) == 2


def test_conflicting_chain_bound_writer_busy_and_immutable_identity(tmp_path):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    chain.view = replace(chain.view, authorized=False)
    assert outbox.step() and state(verifier, attempt)["reason"] == "registry_authorization_unavailable"
    chain.view = replace(chain.view, authorized=True, pending_nonce=1)
    tick(outbox, clock)
    assert state(verifier, attempt)["reason"] == "signer_nonce_busy"
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with verifier._write() as db:
            db.execute("UPDATE v8_confirmation_outbox SET evidence='bad' WHERE attempt=?", (attempt,))
    chain.view = replace(chain.view, state="conflict")
    tick(outbox, clock)
    assert state(verifier, attempt)["reason"] == "chain_conflict"
    chain.view = replace(chain.view, state="clear", pending_nonce=0)
    tick(outbox, clock)
    assert state(verifier, attempt)["reason"] == "chain_conflict" and not chain.sent


def test_clean_nonce_bounded_retries_then_reconciliation_only(tmp_path):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    chain.auto_include = False
    chain.failure = ChainUnavailable
    assert outbox.step() and state(verifier, attempt)["status"] == "prepared"
    for seconds in (2, 2, 4, 8, 16, 32):
        assert tick(outbox, clock, seconds * 1_000)
    assert len(chain.sent) == 6 and len({item.hash for item in chain.sent}) == 1
    tick(outbox, clock, 32_000)
    assert state(verifier, attempt)["reason"] == "broadcast_budget_exhausted"
    chain.view = replace(chain.view, state="included", receipt=Receipt(chain.sent[0].hash, 8, tag("block"), 0))
    tick(outbox, clock)
    assert state(verifier, attempt)["status"] == "finalized" and len(chain.sent) == 6


def test_no_transmission_after_unverifiable_terminal_witness(tmp_path, monkeypatch):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    with monkeypatch.context() as patch:
        patch.setattr(verifier, "_seal_candidates", lambda: None)
        finish(verifier, clock, admission)
        assert not outbox.step()
    clock.now = T0 + 75_001
    verifier.claim()
    assert state(verifier, attempt)["reason"] == "terminal_commit_timing_unproven"
    assert not outbox.step() and not chain.sent


def test_prepared_bytes_retained_but_unexplained_pending_nonce_blocks_send(tmp_path):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    assert outbox.step()
    chain.view = replace(chain.view, pending_nonce=1)
    assert tick(outbox, clock)
    assert state(verifier, attempt)["reason"] == "nonce_conflict" and not chain.sent


def test_interruption_before_broadcast_preserves_intent_and_reuses_signed_identity(tmp_path, monkeypatch):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    assert outbox.step()
    with verifier._read() as db:
        original = db.execute("SELECT hash,raw FROM v8_confirmation_transaction WHERE attempt=?", (attempt,)).fetchone()

    def interrupted(*_):
        raise RuntimeError("interruption after local intent but before RPC")

    with monkeypatch.context() as patch:
        patch.setattr(outbox, "_publish", interrupted)
        with pytest.raises(RuntimeError, match="interruption"):
            tick(outbox, clock)
    assert state(verifier, attempt)["status"] == "sending" and not chain.sent
    restarted = ConfirmationOutbox(verifier, chain, enabled=True)
    assert tick(restarted, clock, 31_000)
    only, = chain.sent
    assert (only.hash, only.raw) == tuple(original)


def test_reverted_receipt_and_expired_broadcast_window(tmp_path):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    chain.auto_include = False
    assert outbox.step() and tick(outbox, clock)
    tx, = chain.sent
    chain.view = replace(chain.view, state="reverted", height=10, receipt=Receipt(tx.hash, 10, tag("revert"), None))
    tick(outbox, clock)
    assert state(verifier, attempt)["status"] == "included"
    assert state(verifier, attempt)["reason"] == "transaction_reverted"
    chain.view = replace(chain.view, height=12, prior_canonical=True)
    tick(outbox, clock)
    assert state(verifier, attempt)["status"] == "failed"
    chain.view = ChainView("clear", 12, 0, 0, True, 100, prior_canonical=False)
    tick(outbox, clock, 601_000)
    assert state(verifier, attempt)["reason"] == "broadcast_budget_exhausted"
    assert len(chain.sent) == 1
