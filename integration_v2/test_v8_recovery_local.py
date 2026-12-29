"""The real companion registry and the Python recovery outbox on loopback."""

import json
import os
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
