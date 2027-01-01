"""Additional real-node boundary probes against the frozen implementation."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

from cf_v2.hash_provider import HashProvider
from cf_v2.recovery_evidence import Recurrence
from cf_v2.recovery_outbox import ConfirmationOutbox
from cf_v2.recovery_transport import RecoveryRegistryTransport
from integration_v2.test_local_ledger import deploy_writer, local_node
from tests_v2.test_v8_recovery_evidence import action, signed, tag
from tests_v2.test_v8_recovery_outbox import setup, state, tick
from tests_v2.test_v8_recovery_verifier import finish


@pytest.mark.parametrize("case", ("concurrent", "recurrence_before_send", "conflicting_rpc_view"))
def test_boundary_case(case, local_node, tmp_path, monkeypatch):
    web3, ledger_artifact = local_node
    reader, signer = deploy_writer(web3, ledger_artifact)
    source = ledger_artifact.parent.parent / "RecoveryRegistryV2.sol/RecoveryRegistryV2.json"
    abi = json.loads(source.read_text("utf-8"))
    factory = web3.eth.contract(abi=abi["abi"], bytecode=abi["bytecode"])
    admin, guardian = web3.eth.accounts[:2]
    deployed = web3.eth.wait_for_transaction_receipt(
        factory.constructor(reader.contract.address, admin, guardian, 1, 1).transact({"from": admin}))
    registry = web3.eth.contract(address=deployed["contractAddress"], abi=abi["abi"])
    web3.eth.wait_for_transaction_receipt(registry.functions.setWriter(signer.address, True).transact({"from": admin}))
    sent = []

    class ObservedTransport(RecoveryRegistryTransport):
        def publish(self, transaction, attempt):
            super().publish(transaction, attempt)
            sent.append(transaction.hash)

    transport = ObservedTransport(web3.provider.endpoint_uri, signer.key, chain_id=web3.eth.chain_id,
                                  genesis=web3.to_hex(web3.eth.get_block(0)["hash"]), registry=registry.address,
                                  ledger=reader.contract.address, deployment_block=deployed["blockNumber"],
                                  algorithm=HashProvider().algorithm)
    verifier, clock, _, _ = setup(tmp_path, bind=False)
    worker = ConfirmationOutbox(verifier, transport, enabled=True)
    worker.set_mode("normal")
    admission = action(incident=case)
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    if case == "concurrent":
        other = ConfirmationOutbox(verifier, transport, enabled=True)
        with ThreadPoolExecutor(2) as processes:
            assert sorted(processes.map(lambda runner: runner.step(), (worker, other))) == [False, True]
            clock.now += 2_000
            assert sorted(processes.map(lambda runner: runner.step(), (worker, other))) == [False, True]
        for _ in range(2):
            web3.provider.make_request("evm_mine", [])
        assert tick(worker, clock) and state(verifier, attempt)["status"] == "finalized"
    elif case == "recurrence_before_send":
        assert worker.step()
        publish = worker._publish

        def recurrence(*args):
            observed = signed(Recurrence, "recurrence", target=admission.target, observed_ms=clock.now,
                              evidence=tag("boundary", "recurrence"), origin=tag("boundary", "origin"))
            assert verifier.link_recurrence(observed)
            return publish(*args)

        monkeypatch.setattr(worker, "_publish", recurrence)
        assert tick(worker, clock) and state(verifier, attempt)["reason"] == "recurrence"
    else:
        reconcile = transport.reconcile

        def inconsistent(*args):
            actual = reconcile(*args)
            assert actual.state == "clear"
            return replace(actual, state="conflict")

        monkeypatch.setattr(transport, "reconcile", inconsistent)
        assert worker.step() and state(verifier, attempt)["reason"] == "chain_conflict"
    events = registry.events.RecoveryConfirmed().get_logs(from_block=deployed["blockNumber"])
    assert len(sent) == len(events) == int(case == "concurrent")
    observed = state(verifier, attempt)
    output = {"case": case, "attempt": attempt, "application_submissions": len(sent), "canonical_writes": len(events),
              "status": observed["status"], "reason": observed["reason"],
              "canonical_receipt": json.loads(observed["receipt"]) if observed["receipt"] else None}
    if os.environ.get("CF_V8_BOUNDARY_RECEIPTS"):
        destination = Path(os.environ["CF_V8_BOUNDARY_RECEIPTS"]) / f"{case}.json"
        destination.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
