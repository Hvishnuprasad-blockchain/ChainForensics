"""The real companion registry and the Python recovery outbox on loopback."""

import asyncio
import json
import os
from time import monotonic, time_ns
from collections import Counter
from pathlib import Path

import pytest
from web3.exceptions import ContractLogicError

from cf_v2.hash_provider import HashProvider
from cf_v2.ledger_client import digest_ref
from cf_v2.recovery_outbox import ChainUnavailable, ConfirmationOutbox
from cf_v2.recovery_transport import RecoveryRegistryTransport, _tagged
from cf_v2.recovery_verifier import EnhancedRecoveryVerifier
from integration_v2.test_local_ledger import deploy_writer, local_node
from tests_v2.test_v8_recovery_evidence import T0, action, authority, bundle
from tests_v2.test_v8_recovery_outbox import state, tick
from tests_v2.test_v8_recovery_verifier import Clock, SAMPLES


def test_recovery_registry_outcomes_ambiguity_and_canonical_reorg(local_node, tmp_path):
    web3, ledger_artifact = local_node
    reader, signer = deploy_writer(web3, ledger_artifact)
    folder = ledger_artifact.parent.parent
    artifact = json.loads((folder / "RecoveryRegistryV2.sol/RecoveryRegistryV2.json").read_text(encoding="utf-8"))
    factory = web3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    admin, guardian, unauthorized = web3.eth.accounts[:3]
    deployment = web3.eth.wait_for_transaction_receipt(factory.constructor(reader.contract.address, admin, guardian, 1, 1)
                                                       .transact({"from": admin}))
    registry = web3.eth.contract(address=deployment["contractAddress"], abi=artifact["abi"])
    web3.eth.wait_for_transaction_receipt(registry.functions.setWriter(signer.address, True).transact({"from": admin}))
    sends = []

    class AmbiguousTransport(RecoveryRegistryTransport):
        def publish(self, transaction, attempt):
            sends.append(transaction.hash)
            super().publish(transaction, attempt)
            if len(sends) == 1:
                raise ChainUnavailable("fixture lost accepted acknowledgement")

    provider = HashProvider()
    transport = AmbiguousTransport(web3.provider.endpoint_uri, signer.key, chain_id=web3.eth.chain_id,
                                   genesis=web3.to_hex(web3.eth.get_block(0)["hash"]), registry=registry.address,
                                   ledger=reader.contract.address, deployment_block=deployment["blockNumber"],
                                   algorithm=provider.algorithm)
    clock = Clock()
    verifier = EnhancedRecoveryVerifier(tmp_path / "v8.sqlite3", provider, authority(), clock_ms=clock)
    queue = ConfirmationOutbox(verifier, transport, enabled=True)
    queue.set_mode("normal")
    verdicts = {"all-pass": (False, False, False), "mixed": (False, True, False), "all-fail": (True, True, True)}
    admissions = {label: action(incident=label) for label in verdicts}
    attempts = {label: verifier.admit(remediation) for label, remediation in admissions.items()}
    for number, offset in enumerate(SAMPLES):
        clock.now = T0 + offset
        for _ in verdicts:
            claim = verifier.claim()
            label = claim.target.incident
            assert verifier.complete(claim, bundle(admissions[label], number, clock.now, fail=verdicts[label][number]))
    for label, expected in (("all-pass", "fully_recovered"), ("mixed", "still_at_risk"), ("all-fail", "escalated")):
        assert verifier.get(attempts[label])["outcome"] == expected
    good = attempts["all-pass"]
    expected = state(verifier, good)["evidence"]
    for label in ("mixed", "all-fail"):
        ident = attempts[label]
        assert state(verifier, ident) is None
        assert registry.functions.recoveryConfirmation(digest_ref(_tagged(ident))).call()[0] == 0
    with pytest.raises(ContractLogicError):
        registry.functions.confirmRecovery(digest_ref(_tagged(good)), digest_ref(_tagged(expected))).call({"from": unauthorized})
    with pytest.raises(ValueError, match="loopback RPC"):
        RecoveryRegistryTransport("http://192.0.2.1:8545", signer.key, chain_id=web3.eth.chain_id,
                                 genesis=transport.binding["genesis"], registry=registry.address,
                                 ledger=reader.contract.address, deployment_block=deployment["blockNumber"],
                                 algorithm=provider.algorithm)
    actual_genesis = transport.binding["genesis"]
    transport.binding["genesis"] = "0x" + "12" * 32
    with pytest.raises(ChainUnavailable):
        transport.reconcile(good, expected, (), None)
    transport.binding["genesis"] = actual_genesis
    snapshot = web3.provider.make_request("evm_snapshot", [])["result"]
    assert queue.step() and state(verifier, good)["status"] == "prepared"
    assert tick(queue, clock) and state(verifier, good)["status"] == "ambiguous"
    restarted = ConfirmationOutbox(verifier, transport, enabled=True)
    assert tick(restarted, clock) and state(verifier, good)["status"] == "included"
    for _ in range(2):
        web3.provider.make_request("evm_mine", [])
    assert tick(restarted, clock) and state(verifier, good)["status"] == "finalized"
    historical = json.loads(state(verifier, good)["receipt"])
    assert len(sends) == 1
    eventual_nonce = web3.eth.get_transaction_count(signer.address)
    proposed_repeat = transport.prepare(good, expected, eventual_nonce, web3.eth.gas_price)
    with pytest.raises(ChainUnavailable, match="already exists"):
        RecoveryRegistryTransport.publish(transport, proposed_repeat, good)
    assert web3.eth.get_transaction_count(signer.address) == eventual_nonce
    assert web3.provider.make_request("evm_revert", [snapshot])["result"]
    web3.provider.make_request("evm_increaseTime", [3])
    assert tick(restarted, clock) and state(verifier, good)["status"] == "submitted"
    assert tick(restarted, clock) and state(verifier, good)["status"] == "included"
    for _ in range(2):
        web3.provider.make_request("evm_mine", [])
    assert tick(restarted, clock) and state(verifier, good)["status"] == "finalized"
    receipt = json.loads(state(verifier, good)["receipt"])
    logs = registry.events.RecoveryConfirmed().get_logs(from_block=deployment["blockNumber"])
    assert receipt["block_hash"] != historical["block_hash"] and len(logs) == 1 and len(sends) == 2
    assert web3.to_hex(logs[0]["transactionHash"]) == receipt["tx"]
    with verifier._read() as db:
        intents = Counter(row[0] for row in db.execute("SELECT attempt FROM v8_confirmation_observation WHERE reason='send_intent'"))
        hashes = dict(db.execute("SELECT hash,attempt FROM v8_confirmation_transaction"))
        assert intents[good] == 2
        assert intents[attempts["mixed"]] == intents[attempts["all-fail"]] == 0
        assert db.execute("SELECT COUNT(*) FROM v8_confirmation_observation WHERE reason='orphaned_receipt'").fetchone()[0] == 1
    submitted = Counter(hashes[tx] for tx in sends)
    writes = Counter(tuple(event["args"]["recoveryId"].values()) for event in logs)
    assert [submitted[attempts[label]] for label in verdicts] == [2, 0, 0]
    assert [writes[digest_ref(_tagged(attempts[label]))] for label in verdicts] == [1, 0, 0]
    if os.environ.get("CF_V8_LOCAL_RECEIPT"):
        Path(os.environ["CF_V8_LOCAL_RECEIPT"]).write_text(json.dumps({
            "registry": registry.address, "head": web3.eth.block_number, "outcomes": {
                label: {"attempt": attempt, "application_send_intents": intents[attempt],
                        "application_submissions": submitted[attempt],
                        "successful_canonical_writes": writes[digest_ref(_tagged(attempt))]}
                for label, attempt in attempts.items()}, "previous_receipt": historical, "canonical_receipt": receipt,
            "registry_event": {"address": logs[0]["address"], "writer": logs[0]["args"]["writer"],
                               "recovery_identity": good, "evidence": expected}}, indent=2) + "\n", encoding="utf-8")


@pytest.mark.skipif(not os.environ.get("CF_V8_TIMING_RECEIPT"), reason="explicit twelve-attempt wall-clock qualification")
def test_twelve_measured_recoveries(local_node, tmp_path, monkeypatch):
    from tests_v2 import test_v8_recovery_evidence as fixture

    web3, ledger_artifact = local_node
    reader, signer = deploy_writer(web3, ledger_artifact)
    definition = json.loads((ledger_artifact.parent.parent / "RecoveryRegistryV2.sol/RecoveryRegistryV2.json").read_text("utf-8"))
    factory = web3.eth.contract(abi=definition["abi"], bytecode=definition["bytecode"])
    admin, guardian = web3.eth.accounts[:2]
    deployment = web3.eth.wait_for_transaction_receipt(factory.constructor(reader.contract.address, admin, guardian, 1, 1)
                                                       .transact({"from": admin}))
    registry = web3.eth.contract(address=deployment["contractAddress"], abi=definition["abi"])
    web3.eth.wait_for_transaction_receipt(registry.functions.setWriter(signer.address, True).transact({"from": admin}))
    sent = Counter()

    class CountingTransport(RecoveryRegistryTransport):
        def publish(self, transaction, attempt):
            super().publish(transaction, attempt)
            sent[attempt] += 1

    provider = HashProvider()
    transport = CountingTransport(web3.provider.endpoint_uri, signer.key, chain_id=web3.eth.chain_id,
                                  genesis=web3.to_hex(web3.eth.get_block(0)["hash"]), registry=registry.address,
                                  ledger=reader.contract.address, deployment_block=deployment["blockNumber"],
                                  algorithm=provider.algorithm)
    scenarios = {f"timing-{group}-{index}": faults for group, faults in {
        "positive": (False, False, False), "mixed": (False, True, False), "negative": (True, True, True),
    }.items() for index in range(4)}

    async def run():
        epoch = time_ns() // 1_000_000
        monkeypatch.setattr(fixture, "T0", epoch)
        authority = fixture.authority(overrides={role: {"valid_until_ms": epoch + 240_000} for role in fixture.ROLES})
        verifier = EnhancedRecoveryVerifier(tmp_path / "measured.sqlite3", provider, authority)
        outbox = ConfirmationOutbox(verifier, transport, enabled=True)
        outbox.set_mode("normal")
        assert await asyncio.to_thread(verifier.claim) is None
        assert not await asyncio.to_thread(outbox.step)
        async def mine():
            while True:
                await asyncio.to_thread(web3.provider.make_request, "evm_mine", [])
                await asyncio.sleep(.25)

        async def source(claim):
            incident = claim.target.incident
            return fixture.bundle(admissions[incident], claim.slot, time_ns() // 1_000_000,
                                  fail=scenarios[incident][claim.slot])

        workers = [asyncio.create_task(task) for task in (verifier.run(source, workers=16), outbox.run(), mine())]
        try:
            await asyncio.sleep(0)
            epoch = time_ns() // 1_000_000
            begun = monotonic()
            monkeypatch.setattr(fixture, "T0", epoch)
            admissions = {name: fixture.action(incident=name) for name in scenarios}
            attempts = {name: await asyncio.to_thread(verifier.admit, record) for name, record in admissions.items()}
            async with asyncio.timeout(103):
                while True:
                    current = {name: await asyncio.to_thread(verifier.get, ident) for name, ident in attempts.items()}
                    chain = {name: await asyncio.to_thread(state, verifier, ident) for name, ident in attempts.items()}
                    ready = all(item["state"] in ("terminal", "unresolved") for item in current.values())
                    settled = sum(item is not None and item["status"] == "finalized" for item in chain.values())
                    if ready and (settled == 4 or any(item["state"] == "unresolved" for item in current.values())):
                        break
                    for worker in workers:
                        if worker.done():
                            worker.result()
                    await asyncio.sleep(.10)
            elapsed = monotonic() - begun
            events = await asyncio.to_thread(registry.events.RecoveryConfirmed().get_logs, from_block=deployment["blockNumber"])
        finally:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
        output = []
        for name, ident in attempts.items():
            faults = scenarios[name]
            oracle = "escalated" if all(faults) else "still_at_risk" if any(faults) else "fully_recovered"
            with verifier._read() as db:
                admitted = db.execute("SELECT stamp_ms FROM v8_recovery_audit WHERE attempt=? AND reason='admitted'",
                                      (ident,)).fetchone()[0]
                checks = [dict(item) for item in db.execute("SELECT number,status,observation,observed_commit_ms "
                                                           "FROM v8_recovery_slot WHERE attempt=? ORDER BY number", (ident,))]
                finalized = db.execute("SELECT stamp_ms FROM v8_confirmation_observation WHERE attempt=? "
                                       "AND reason='finalized' ORDER BY sequence LIMIT 1", (ident,)).fetchone()
                submitted = db.execute("SELECT stamp_ms FROM v8_confirmation_observation WHERE attempt=? "
                                       "AND reason='send_intent' ORDER BY sequence LIMIT 1", (ident,)).fetchone()
                witness = db.execute("SELECT durable_ms FROM v8_recovery_candidate WHERE attempt=?", (ident,)).fetchone()
            actual = current[name]["outcome"]
            receipt = json.loads(chain[name]["receipt"]) if chain[name] and chain[name]["receipt"] else None
            tagged = digest_ref(_tagged(ident))
            matching = [event for event in events if tuple(event["args"]["recoveryId"].values()) == tagged]
            assert actual == oracle
            assert [item["status"] for item in checks] == ["fail" if item else "pass" for item in faults]
            offsets = []
            for check, offset in zip(checks, SAMPLES):
                sample = json.loads(check["observation"])["sensor"]
                assert sample["observed_ms"] - sample["interval_start_ms"] == 5_000
                assert epoch + offset <= sample["observed_ms"] <= check["observed_commit_ms"] <= epoch + offset + 10_000
                offsets.append({"slot": check["number"], "coverage_start_ms": sample["interval_start_ms"],
                                "observed_ms": sample["observed_ms"], "check_durable_ms": check["observed_commit_ms"]})
            assert 0 <= admitted - epoch <= 10_000
            assert sent[ident] == len(matching) == int(oracle == "fully_recovered")
            if receipt:
                assert witness[0] <= epoch + 75_000 and finalized is not None
                assert 0 <= finalized[0] - submitted[0] <= 30_000
                assert web3.eth.block_number - receipt["block"] + 1 >= 3
                assert web3.to_hex(matching[0]["blockHash"]) == receipt["block_hash"]
                assert web3.to_hex(matching[0]["transactionHash"]) == receipt["tx"]
            output.append({"case": name, "attempt": ident, "oracle": oracle, "outcome": actual, "t0_ms": epoch,
                           "admitted_ms": admitted, "checks": offsets, "terminal_ms": current[name]["finalized_ms"],
                           "witness_ms": witness[0] if witness else None, "submissions": sent[ident],
                           "first_submission_intent_ms": submitted[0] if submitted else None,
                           "canonical_writes": len(matching), "finalized_confirmation_ms": finalized[0] if finalized else None,
                           "receipt": receipt})
        result = {"elapsed_seconds": elapsed, "attempts": output}
        Path(os.environ["CF_V8_TIMING_RECEIPT"]).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"Twelve actual recovery attempts completed in {elapsed:.3f}s")

    asyncio.run(run())
