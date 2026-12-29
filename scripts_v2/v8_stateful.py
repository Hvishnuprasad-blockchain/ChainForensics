"""Run one preregistered V8 Hypothesis seed with an independent chain model."""

import argparse
import json
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

import hypothesis
from hypothesis import Phase, seed, settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, get_state_machine_test, initialize, rule

from cf_v2.hash_provider import HashProvider
from cf_v2.recovery_evidence import Recurrence
from cf_v2.recovery_outbox import ChainUnavailable, ChainView, ConfirmationOutbox, Receipt
from cf_v2.recovery_verifier import EnhancedRecoveryVerifier
from tests_v2.test_v8_recovery_evidence import ROLES, T0, action, authority, bundle, signed, tag
from tests_v2.test_v8_recovery_outbox import Chain, state
from tests_v2.test_v8_recovery_verifier import Clock, SAMPLES

FAULTS = (
    "missing", "inconclusive", "expired", "out_of_order", "duplicate_observation", "lease_expiry", "stale_fence",
    "concurrent_claim", "concurrent_finalization", "recurrence_before", "recurrence_after", "unauthorized_admission",
    "unauthorized_evidence", "rollback_verification", "rollback_outbox", "restart_before_preparation", "crash_prepared",
    "crash_intent", "crash_after_send", "crash_after_inclusion", "rpc_outage", "ack_accepted", "ack_unaccepted",
    "duplicate_delivery", "known_replacement", "unknown_replacement", "canonical_revert", "receipt_mismatch",
    "reorganization", "deep_reorganization", "security_hold", "invalid_witness", "unauthorized_writer",
)
CONFIGURED_STEPS = 40
GENERATED_STEPS = CONFIGURED_STEPS - 1  # Hypothesis counts the single initializer against the step limit.
UNRESOLVED = {"missing", "inconclusive", "expired", "duplicate_observation", "lease_expiry", "unauthorized_evidence"}
BLOCKED = {"invalid_witness", "recurrence_before", "unknown_replacement", "canonical_revert", "receipt_mismatch",
           "deep_reorganization", "security_hold", "unauthorized_writer"}


class Interruption(RuntimeError):
    pass


class OracleChain(Chain):
    def __init__(self, scenario):
        super().__init__()
        self.scenario = scenario
        self.canonical = set()
        self.history = []

    def publish(self, tx, attempt):
        owner = self.scenario
        assert attempt == owner.attempt and owner.can_send, "I1/I2/I4: oracle rejects this submission"
        assert attempt not in self.canonical, "I3: duplicate publication after canonical confirmation"
        before = len(self.sent)
        try:
            super().publish(tx, attempt)
        finally:
            if self.auto_include and len(self.sent) > before:
                self.canonical.add(attempt)
                self.history.append(self.view.receipt)


def interrupt(*args):
    raise Interruption("generated process boundary interruption")


class Scenario:
    def __init__(self, path, bits, incident, jitter, detector, fault=None):
        self.path, self.bits, self.fault = path, bits, fault
        self.clock = Clock()
        self.admission = action(incident=incident, detector=detector)
        self.jitter = jitter
        self.enrollment = authority(overrides={role: {"valid_until_ms": T0 + 900_000} for role in ROLES})
        self.chain = OracleChain(self)
        self.reopen()
        self.outbox.set_mode("normal")
        self.attempt = self.verifier.identity(self.admission.target)
        self.can_send = False
        self.eligible = False
        self.activated = False
        self.claim = None
        self.ops = deque([("admission", self.admit)])
        if fault == "unauthorized_admission":
            return
        count = 1 if fault in UNRESOLVED and fault != "duplicate_observation" else 2 if fault == "duplicate_observation" else 3
        for slot in range(count):
            self.ops.append(("claim", lambda slot=slot: self.acquire(slot)))
            self.ops.append(("observation", lambda slot=slot: self.complete(slot)))
        if fault in UNRESOLVED or fault == "invalid_witness":
            self.ops.append(("expiry_sweep", self.expire))
        else:
            self.ops.extend(("outbox", lambda n=n: self.advance(n)) for n in range(12))

    def reopen(self):
        self.verifier = EnhancedRecoveryVerifier(self.path, HashProvider(), self.enrollment, clock_ms=self.clock)
        self.outbox = ConfirmationOutbox(self.verifier, self.chain, enabled=True)

    def admit(self):
        if self.fault == "unauthorized_admission":
            try:
                self.verifier.admit(self.admission.model_copy(update={"signature": "0" * 128}))
            except ValueError:
                self.activated = True
            else:
                raise AssertionError("unauthenticated recovery admission succeeded")
        else:
            assert self.verifier.admit(self.admission) == self.attempt

    def acquire(self, slot):
        self.clock.now = T0 + SAMPLES[slot] + self.jitter
        if self.fault == "expired":
            self.clock.now += 10_001
            assert self.verifier.claim() is None
            self.activated = True
        elif self.fault == "concurrent_claim" and slot == 0:
            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(lambda _: self.verifier.claim(), range(2)))
            self.claim, = [item for item in results if item is not None]
            self.activated = True
        else:
            self.claim = self.verifier.claim()

    def complete(self, slot):
        if self.fault == "expired":
            assert self.verifier.get(self.attempt)["state"] == "unresolved"
            return
        data = bundle(self.admission, slot, self.clock.now, fail=self.bits[slot])
        if self.fault == "lease_expiry":
            self.clock.now += 10_000
            assert self.verifier.claim() is None and not self.verifier.complete(self.claim, data)
        elif self.fault == "missing":
            assert not self.verifier.complete(self.claim, None)
        elif self.fault == "inconclusive":
            data = bundle(self.admission, slot, self.clock.now, health={"result": "inconclusive"})
            assert not self.verifier.complete(self.claim, data)
        elif self.fault == "unauthorized_evidence":
            assert not self.verifier.complete(self.claim, data.model_copy(update={"sensor": data.sensor.model_copy(
                update={"signature": "0" * 128})}))
        elif self.fault == "duplicate_observation" and slot == 1:
            fields = data.sensor.model_dump(exclude={"issuer", "signature", "evidence"})
            repeated = signed(type(data.sensor), "sensor", **fields, evidence=bundle(self.admission, 0, T0 + SAMPLES[0]).sensor.evidence)
            assert not self.verifier.complete(self.claim, data.model_copy(update={"sensor": repeated}))
        else:
            if slot == 0 and self.fault in {"stale_fence", "out_of_order"}:
                wrong = replace(self.claim, fence=99) if self.fault == "stale_fence" else replace(self.claim, slot=2)
                assert not self.verifier.complete(wrong, data)
                self.activated = True
            if slot == 2 and self.fault == "concurrent_finalization":
                with ThreadPoolExecutor(2) as pool:
                    results = list(pool.map(lambda _: self.verifier.complete(self.claim, data), range(2)))
                assert sorted(results) == [False, True]
                self.activated = True
            elif slot == 2 and self.fault in {"rollback_verification", "invalid_witness"}:
                if self.fault == "rollback_verification":
                    with patch.object(self.verifier, "_finalize", side_effect=Interruption):
                        self.expect_interruption(lambda: self.verifier.complete(self.claim, data))
                    self.reopen()
                    assert self.verifier.claim() is None
                    assert self.verifier.claim() is None
                else:
                    with patch.object(self.verifier, "_seal_candidates"):
                        assert self.verifier.complete(self.claim, data)
                self.activated = True
            else:
                assert self.verifier.complete(self.claim, data)
            if slot == 2:
                self.eligible = not any(self.bits) and self.fault != "invalid_witness"
                self.can_send = self.eligible
            return
        self.activated = True

    @staticmethod
    def expect_interruption(fn):
        try:
            fn()
        except Interruption:
            return
        raise AssertionError("fault injection did not reach its boundary")

    def expire(self):
        self.clock.now = T0 + 75_001
        assert self.verifier.claim() is None
        assert self.verifier.get(self.attempt)["operational_status"] == "unresolved"

    def recur(self):
        event = signed(Recurrence, "recurrence", target=self.admission.target, observed_ms=self.clock.now,
                       evidence=tag("recurrence"), origin=tag("origin"))
        assert self.verifier.link_recurrence(event)
        self.can_send = False
        self.activated = True

    def advance(self, n):
        self.clock.now += 2_000
        fault = self.fault
        if n == 0 and fault == "restart_before_preparation":
            self.reopen()
            self.activated = True
        if n == 0 and fault in {"security_hold", "unauthorized_writer"}:
            if fault == "security_hold":
                self.outbox.set_mode("hold")
            else:
                self.chain.view = replace(self.chain.view, authorized=False)
            self.can_send = False
            self.activated = True
        if n == 0 and fault == "rollback_outbox":
            with patch.object(self.chain, "prepare", side_effect=Interruption):
                self.expect_interruption(self.outbox.step)
            with self.verifier._read() as db:
                assert db.execute("SELECT COUNT(*) FROM v8_confirmation_nonce").fetchone()[0] == 0
            self.clock.now += 31_000
            self.activated = True
        if n == 1 and fault == "crash_prepared":
            assert state(self.verifier, self.attempt)["status"] == "prepared"
            self.reopen()
            self.activated = True
        if n == 1 and fault == "recurrence_before":
            publish = self.outbox._publish

            def race(*args):
                self.recur()
                publish(*args)

            with patch.object(self.outbox, "_publish", side_effect=race):
                self.outbox.step()
            assert not self.chain.sent
            return
        if n == 1 and fault == "crash_intent":
            with patch.object(self.outbox, "_publish", side_effect=Interruption):
                self.expect_interruption(self.outbox.step)
            assert state(self.verifier, self.attempt)["status"] == "sending" and not self.chain.sent
            self.activated = True
            self.clock.now += 31_000
            self.reopen()
            return
        if n == 1 and fault in {"ack_accepted", "ack_unaccepted", "crash_after_send", "recurrence_after"}:
            self.chain.auto_include = fault != "ack_unaccepted"
            self.chain.failure = Interruption if fault == "crash_after_send" else ChainUnavailable
            if fault == "crash_after_send":
                self.expect_interruption(self.outbox.step)
                self.clock.now += 31_000
                self.reopen()
            else:
                assert self.outbox.step() and state(self.verifier, self.attempt)["status"] == "ambiguous"
            self.activated = True
            self.chain.failure = None
            self.chain.auto_include = True
            if fault == "recurrence_after":
                self.recur()
            return
        if n == 1 and fault in {"known_replacement", "unknown_replacement", "receipt_mismatch", "canonical_revert"}:
            self.chain.auto_include = False
            assert self.outbox.step()
            return
        if n == 2 and fault == "rpc_outage":
            self.chain.fail_read = True
            assert self.outbox.step() and state(self.verifier, self.attempt)["reason"] == "rpc_unavailable"
            self.chain.fail_read = False
            self.activated = True
            return
        if n == 2 and fault == "crash_after_inclusion":
            original = self.outbox._release

            def fail(db, row, now, status, *args, **kwargs):
                original(db, row, now, status, *args, **kwargs)
                if status == "included":
                    raise Interruption()

            with patch.object(self.outbox, "_release", side_effect=fail):
                self.expect_interruption(self.outbox.step)
            self.activated = True
            self.clock.now += 31_000
            return
        if n == 2 and fault in {"known_replacement", "unknown_replacement", "receipt_mismatch", "canonical_revert"}:
            original, = self.chain.sent
            if fault == "known_replacement":
                self.clock.now += 60_000
                self.chain.view = ChainView("pending", 10, original.nonce, original.nonce + 1, True, 100, pending_hash=original.hash)
            elif fault == "canonical_revert":
                self.chain.view = ChainView("reverted", 12, 1, 1, True, 100, Receipt(original.hash, 10, tag("reverted"), None))
            else:
                self.chain.view = replace(self.chain.view, state="nonce_conflict" if fault == "unknown_replacement" else "conflict")
            assert self.outbox.step()
            self.activated = True
            self.chain.auto_include = True
            return
        if n == 3 and fault == "duplicate_delivery":
            assert self.verifier.admit(self.admission) == self.attempt
            self.activated = True
        if n == 5 and fault in {"reorganization", "deep_reorganization"}:
            assert state(self.verifier, self.attempt)["status"] == "finalized"
            self.chain.canonical.clear()
            self.chain.view = ChainView("clear", 45 if fault == "deep_reorganization" else 12, 0, 0, True, 100,
                                        prior_canonical=False)
            self.activated = True
        elif self.chain.view.state in ("included", "reverted") and n >= 3:
            self.chain.view = replace(self.chain.view, height=max(self.chain.view.height, 12), prior_canonical=True)
        self.outbox.step()

    def operation(self, extra):
        if self.ops:
            name, operation = self.ops.popleft()
            operation()
        else:
            name = extra
            if extra == "read":
                self.verifier.get(self.attempt)
            elif extra == "reopen":
                self.reopen()
            else:
                self.clock.now += 2_000
                self.outbox.step()
        outbox = state(self.verifier, self.attempt)
        if outbox is not None and outbox["status"] == "finalized":
            assert self.chain.canonical == {self.attempt}, "Finalized without canonical registry history"
        return name

    def verify(self):
        eligible = self.eligible and self.fault not in {"recurrence_before", "security_hold", "unauthorized_writer"}
        if not eligible:
            assert not self.chain.canonical and not self.chain.sent
        observed = self.verifier.get(self.attempt)
        if self.fault is None:
            expected = "escalated" if all(self.bits) else "still_at_risk" if any(self.bits) else "fully_recovered"
            assert observed["outcome"] == expected
        if self.eligible:
            assert observed["outcome"] == "fully_recovered"
            assert [item["status"] for item in observed["checks"]] == ["pass"] * 3
            assert state(self.verifier, self.attempt) is not None
            if self.fault not in BLOCKED:
                assert state(self.verifier, self.attempt)["status"] == "finalized"
                assert self.chain.canonical == {self.attempt}
        return "eligible" if eligible else "ineligible"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=int, choices=range(8101, 8117))
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    begun = monotonic()
    counts, operations, faults, binary, incomplete = (Counter() for _ in range(5))
    order = list(FAULTS)
    Random(args.seed).shuffle(order)
    seen, incomplete_attempts = set(), []

    class Machine(RuleBasedStateMachine):
        @initialize(bits=st.tuples(*(st.booleans(),) * 3), jitter=st.integers(0, 250),
                    detector=st.sampled_from(("rpc_port_probe", "rpc_repeated_auth_failure")))
        def start(self, bits, jitter, detector):
            self.directory = TemporaryDirectory()
            path = Path(self.directory.name)
            ordinal = counts["completed_sequences"]
            fault = order[ordinal % len(order)]
            self.trace = [bits, jitter, detector, fault]
            self.targets = [Scenario(path / "binary.sqlite3", bits, f"binary-{args.seed}-{ordinal}", jitter, detector),
                            Scenario(path / "fault.sqlite3", (False,) * 3, f"fault-{args.seed}-{ordinal}", jitter, detector, fault)]
            self.actual = Counter()
            self.steps = 0

        @rule(extra=st.sampled_from(("read", "reopen", "poll")), prefer=st.integers(0, 1))
        def operate(self, extra, prefer):
            if monotonic() - begun >= 300:
                raise TimeoutError("Approved five-minute seed budget exceeded")
            item = self.targets[prefer]
            if not item.ops and self.targets[1 - prefer].ops:
                item = self.targets[1 - prefer]
            self.actual[item.operation(extra)] += 1
            self.trace.append((extra, prefer))
            self.steps += 1

        def teardown(self):
            try:
                if self.steps != GENERATED_STEPS or any(item.ops for item in self.targets):
                    return
                counts["completed_executions"] += 1
                results = [item.verify() for item in self.targets]
                assert self.targets[1].activated, "Generated fault was not activated"
                trace = tuple(self.trace)
                if trace in seen:
                    counts["duplicate_executions_excluded"] += 1
                    return
                if counts["completed_sequences"] >= 160:
                    counts["executions_over_maximum_excluded"] += 1
                    return
                seen.add(trace)
                counts["completed_sequences"] += 1
                counts.update(results)
                operations.update(self.actual)
                binary["".join("F" if bit else "P" for bit in self.targets[0].bits)] += 1
                faults[self.targets[1].fault] += 1
                for item, result in zip(self.targets, results):
                    if result == "eligible":
                        outbox = state(item.verifier, item.attempt)
                        if outbox["status"] == "finalized":
                            counts["finalized"] += 1
                        else:
                            reason = outbox["reason"] or outbox["status"]
                            incomplete[reason] += 1
                            incomplete_attempts.append({"sequence": counts["completed_sequences"], "attempt": item.attempt,
                                                        "fault": item.fault, "reason": reason})
            finally:
                self.directory.cleanup()

    qualified = False
    try:
        run = get_state_machine_test(Machine, settings=settings(max_examples=160, stateful_step_count=CONFIGURED_STEPS,
                                     deadline=None, database=None, phases=(Phase.generate,)), _min_steps=CONFIGURED_STEPS)
        seed(args.seed)(run)()
        assert len(binary) == 8, "Seed did not exercise all eight binary outcomes"
        assert monotonic() - begun <= 300, "Seed exceeded the approved five-minute budget"
        qualified = True
    finally:
        report = {"seed": args.seed, "hypothesis": hypothesis.__version__, "qualified": qualified,
                  "elapsed_seconds": monotonic() - begun, "max_examples": 160, "steps_per_sequence": CONFIGURED_STEPS,
                  "generated_rules_per_complete_sequence": GENERATED_STEPS,
                  "counts": dict(counts), "operation_counts": dict(operations),
                  "completed_operations": operations.total(), "binary": dict(binary), "faults": dict(faults),
                  "fault_stratum_order": order, "eligible_not_finalized": dict(incomplete),
                  "incomplete_attempts": incomplete_attempts}
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"seed={args.seed} qualified={qualified} completed={counts['completed_sequences']} operations={operations.total()}")


if __name__ == "__main__":
    main()
