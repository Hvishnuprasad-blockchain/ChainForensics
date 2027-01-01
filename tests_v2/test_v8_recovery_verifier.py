import asyncio
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from itertools import product
from time import monotonic, time_ns

import pytest

from cf_v2.flags import Flags, Switch
from cf_v2.hash_provider import HashProvider
from cf_v2.recovery_evidence import Recurrence
from cf_v2.recovery_verifier import EnhancedRecoveryVerifier
from tests_v2.test_v8_recovery_evidence import T0, action, authority, bundle, signed, tag

SAMPLES = (5_000, 35_000, 65_000)


class Clock:
    now = T0

    def __call__(self):
        return self.now


def setup(path, **kwargs):
    clock = Clock()
    service = EnhancedRecoveryVerifier(path, HashProvider(), authority(), clock_ms=clock, **kwargs)
    return service, clock


def finish(service, clock, admission, failed=(False, False, False)):
    for n, offset in enumerate(SAMPLES):
        clock.now = T0 + offset
        claim = service.claim()
        assert claim.slot == n
        assert service.complete(claim, bundle(admission, n, clock.now, fail=failed[n]))


@pytest.mark.parametrize("failed", list(product((False, True), repeat=3)))
def test_all_binary_outcomes_and_only_three_passes_eligible(tmp_path, failed):
    service, clock = setup(tmp_path / "fixture.sqlite3")
    admission = action(detector="rpc_repeated_auth_failure" if failed[0] else "rpc_port_probe")
    ident = service.admit(admission)
    assert service.get(ident)["state"] == "scheduled"
    assert service.claim() is None
    finish(service, clock, admission, failed)
    result = service.get(ident)
    expected = {0: "fully_recovered", 1: "still_at_risk", 2: "still_at_risk", 3: "escalated"}[sum(failed)]
    assert result["outcome"] == expected
    assert [check["status"] for check in result["checks"]] == ["fail" if item else "pass" for item in failed]
    assert bool(result["confirmation_candidate"]) == (not any(failed))
    assert service.claim() is None and service.admit(admission) == ident
    with service._read() as db:
        aggregate = db.execute("SELECT evidence,payload,durable_ms FROM v8_recovery_candidate").fetchall()
        assert len(aggregate) == (0 if any(failed) else 1)
        if not any(failed):
            assert aggregate[0]["evidence"].startswith("sha512:")
            assert aggregate[0]["durable_ms"] == clock.now
        states = [(row[0], row[1]) for row in db.execute("SELECT from_state,to_state FROM v8_recovery_audit ORDER BY sequence")]
        assert states[:4] == [(None, "scheduled"), ("scheduled", "claimed"), ("scheduled", "checking"), ("claimed", "staged")]
        assert states.count(("claimed", "staged")) == 3
        assert states.count(("checking", "terminal")) == 1


def test_retry_timeout_duplicate_and_impossible_retry_remain_unresolved(tmp_path):
    service, clock = setup(tmp_path / "fixture.sqlite3")
    admission = action()
    attempt = service.admit(admission)
    clock.now = T0 + 5_000
    first = service.claim()
    assert not service.complete(first, timed_out=True)
    assert service.claim() is None
    clock.now += 1_000
    second = service.claim()
    assert second.fence == 2
    assert not service.complete(first, bundle(admission, 0, clock.now))
    assert not service.complete(second, bundle(admission, 0, clock.now, health={"result": "inconclusive"}))
    clock.now += 2_000
    third = service.claim()
    assert third.fence == 3
    assert not service.complete(third, bundle(admission, 0, clock.now, sensor={"drops": 1}))
    result = service.get(attempt)
    assert result["state"] == "unresolved" and result["outcome"] is None and result["confirmation_candidate"] is None
    assert [item["status"] for item in result["checks"]] == ["unavailable"] * 3
    assert result["reason"] == "incomplete_sensor_coverage"
    assert not service.complete(third, bundle(admission, 0, clock.now))
    assert service.claim() is None


def test_fencing_concurrent_claim_completion_restart_and_recurrence(tmp_path):
    path = tmp_path / "fixture.sqlite3"
    service, clock = setup(path)
    admission = action()
    attempt = service.admit(admission)
    restarted = EnhancedRecoveryVerifier(path, HashProvider(), authority(), clock_ms=clock)
    with ThreadPoolExecutor(max_workers=2) as pool:
        for n, offset in enumerate(SAMPLES):
            clock.now = T0 + offset
            claims = list(pool.map(lambda verifier: verifier.claim(), (service, restarted)))
            claim, = [item for item in claims if item is not None]
            observation = bundle(admission, n, clock.now)
            outcomes = list(pool.map(lambda verifier: verifier.complete(claim, observation), (service, restarted)))
            assert sorted(outcomes) == [False, True]
    result = restarted.get(attempt)
    assert result["outcome"] == "fully_recovered" and result["confirmation_candidate"]
    clock.now += 500
    recurrence = signed(Recurrence, "recurrence", target=admission.target, observed_ms=clock.now,
                        evidence=tag("new-event"), origin=tag("origin"))
    linked = restarted.link_recurrence(recurrence)
    assert linked and linked != attempt and service.link_recurrence(recurrence) == linked
    after = service.get(attempt)
    assert after["linked_incidents"] == [linked] and after["confirmation_candidate"] is None
    assert after["outcome"] == result["outcome"] and after["checks"] == result["checks"]
    with service._read() as db:
        assert db.execute("SELECT COUNT(*) FROM v8_recovery_candidate").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM v8_recovery_recurrence").fetchone()[0] == 1


def test_expired_lease_unsupported_order_and_late_admission(tmp_path):
    service, clock = setup(tmp_path / "fixture.sqlite3")
    admission = action()
    attempt = service.admit(admission)
    clock.now = T0 + 5_000
    claim = service.claim()
    assert not service.complete(replace(claim, slot=2), bundle(admission, 2, clock.now))
    assert not service.complete(replace(claim, fence=8), bundle(admission, 0, clock.now))
    clock.now += 10_000
    assert service.claim() is None
    assert service.get(attempt)["reason"] == "lease_expired"
    assert not service.complete(claim, bundle(admission, 0, clock.now))
    expired = service.admit(action(action_id="late"))
    assert service.get(expired)["reason"] == "admission_expired"
    assert service.admit(action(detector="rpc_repeated_auth_failure")) is None
    with service._read() as db:
        assert db.execute("SELECT COUNT(*) FROM v8_recovery_audit WHERE reason='conflicting_admission'").fetchone()[0] == 1


def test_boundary_budget_and_clock_regression(tmp_path):
    service, clock = setup(tmp_path / "boundary.sqlite3")
    admission = action()
    clock.now = T0 + 10_000
    ident = service.admit(admission)
    clock.now = T0 + 11_999
    claim = service.claim()
    assert claim.acquisition_deadline_ms == T0 + 14_999
    clock.now = T0 + 14_999
    assert service.complete(claim, bundle(admission, 0, clock.now))
    clock.now -= 1
    assert service.claim() is None
    assert service.get(ident)["reason"] == "untrusted_clock"
    other, clock = setup(tmp_path / "missed.sqlite3")
    missed = other.admit(admission)
    clock.now = T0 + 12_000
    assert other.claim() is None
    assert other.get(missed)["reason"] == "insufficient_slot_budget"


def test_acknowledge_after_restart_and_late_terminal_witness(tmp_path, monkeypatch):
    path = tmp_path / "disposable.sqlite3"
    service, clock = setup(path)
    admission = action()
    ident = service.admit(admission)
    clock.now = T0 + 5_000
    first = service.claim()

    def crash(*_):
        raise OSError("simulated interruption after commit")

    monkeypatch.setattr(service, "_acknowledge", crash)
    with pytest.raises(OSError):
        service.complete(first, bundle(admission, 0, clock.now))
    restarted = EnhancedRecoveryVerifier(path, HashProvider(), authority(), clock_ms=clock)
    assert restarted.get(ident)["checks"][0]["status"] == "staged"
    assert restarted.claim() is None
    assert restarted.get(ident)["checks"][0]["status"] == "pass"
    clock.now = T0 + 35_000
    assert restarted.complete(restarted.claim(), bundle(admission, 1, clock.now))
    clock.now = T0 + 65_000
    last = restarted.claim()
    monkeypatch.setattr(restarted, "_seal_candidates", crash)
    with pytest.raises(OSError):
        restarted.complete(last, bundle(admission, 2, clock.now))
    assert restarted.get(ident)["operational_status"] == "pending_commit_witness"
    assert restarted.get(ident)["confirmation_candidate"] is None
    clock.now = T0 + 75_001
    assert service.claim() is None
    result = service.get(ident)
    assert result["outcome"] == "fully_recovered" and result["confirmation_candidate"] is None
    assert result["operational_status"] == "unresolved" and result["operational_reason"] == "terminal_commit_timing_unproven"


def test_legacy_lookup_is_read_only_and_flag_defaults_off(tmp_path):
    class Reader:
        def get_entry_count(self):
            return 1

        def get_entry(self, index):
            assert index == 0
            return {"event_hash": "a" * 64}

        def mark_recovery_verified(self, _):
            pytest.fail("frozen V1 write invoked")

    unused = tmp_path / "unused.sqlite3"
    assert EnhancedRecoveryVerifier.from_flags(Flags(), unused, authority()) is None and not unused.exists()
    clock = Clock()
    service = EnhancedRecoveryVerifier.from_flags(Flags(multicheck_verify=Switch.ON), unused, authority(),
                                                  legacy_reader=Reader(), clock_ms=clock)
    accepted = service.admit(action(v1_event_hash="a" * 64))
    rejected = service.admit(action(action_id="missing", v1_event_hash="b" * 64))
    assert service.get(accepted)["state"] == "scheduled"
    assert service.get(rejected)["reason"] == "legacy_provenance_unavailable"
    bad = action(action_id="bad").model_copy(update={"signature": "1" * 128})
    with pytest.raises(ValueError, match="Unauthorized"):
        service.admit(bad)


def test_duplicate_support_and_async_acquisition_fault(tmp_path):
    service, clock = setup(tmp_path / "fixture.sqlite3")
    admission = action()
    attempt = service.admit(admission)
    clock.now = T0 + 5_000
    original = bundle(admission, 0, clock.now)
    assert service.complete(service.claim(), original)
    clock.now = T0 + 35_000

    async def outage(_):
        raise TimeoutError()

    assert not asyncio.run(service.run_once(outage))
    clock.now += 1_000
    claim = service.claim()
    duplicate = bundle(admission, 1, clock.now)
    sensor = signed(type(duplicate.sensor), "sensor", **duplicate.sensor.model_dump(exclude={"issuer", "signature", "evidence"}),
                    evidence=original.sensor.evidence)
    assert not service.complete(claim, duplicate.model_copy(update={"sensor": sensor}))
    assert service.get(attempt)["checks"][1]["reason"] == "duplicate_observation"
    with service._read() as db:
        evidence = db.execute("SELECT evidence FROM v8_recovery_audit WHERE reason='duplicate_observation'").fetchone()[0]
    assert evidence.startswith("sha512:")


@pytest.mark.skipif(os.environ.get("CF_V8_REALTIME_FIXTURE") != "1", reason="explicit 75-second wall-time fixture")
def test_elapsed_time_scheduler_fixture(tmp_path, monkeypatch):
    from tests_v2 import test_v8_recovery_evidence as fixture

    async def trial():
        monkeypatch.setattr(fixture, "T0", time_ns() // 1_000_000)
        service = EnhancedRecoveryVerifier(tmp_path / "wall-clock.sqlite3", HashProvider(), fixture.authority())
        assert await asyncio.to_thread(service.claim) is None
        samples = []
        epoch = None

        async def source(claim):
            observed = time_ns() // 1_000_000
            samples.append((claim.slot, observed - epoch))
            return fixture.bundle(admission, claim.slot, observed)

        worker = asyncio.create_task(service.run(source, workers=2))
        try:
            await asyncio.sleep(0)
            epoch = time_ns() // 1_000_000
            start = monotonic()
            monkeypatch.setattr(fixture, "T0", epoch)
            admission = fixture.action()
            attempt = await asyncio.to_thread(service.admit, admission)
            async with asyncio.timeout(78):
                while True:
                    state = await asyncio.to_thread(service.get, attempt)
                    if state["confirmation_candidate"] or state["operational_status"] == "unresolved":
                        break
                    await asyncio.sleep(.1)
            elapsed = monotonic() - start
            print(f"Wall-clock fixture elapsed={elapsed:.3f}s sample_offsets_ms={samples}")
            assert state["outcome"] == "fully_recovered" and state["confirmation_candidate"]
            assert [number for number, _ in samples] == [0, 1, 2]
            assert all(offset <= offset_ms <= offset + 10_000 for (_, offset_ms), offset in zip(samples, SAMPLES))
            assert 65 <= elapsed <= 76
        finally:
            worker.cancel()
            with pytest.raises(asyncio.CancelledError):
                await worker

    asyncio.run(trial())
