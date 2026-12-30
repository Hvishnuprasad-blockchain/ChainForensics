"""Offline registry outage, guarded restore and deep-reorganization qualification."""

import json
import os
import socket
from pathlib import Path
from time import monotonic, sleep

from web3 import Web3

from cf_v2.hash_provider import HashProvider
from cf_v2.ledger_client import digest_ref
from cf_v2.recovery_migration import copy_recovery_store
from cf_v2.recovery_outbox import ConfirmationOutbox
from cf_v2.recovery_transport import RecoveryRegistryTransport, _tagged
from cf_v2.recovery_verifier import EnhancedRecoveryVerifier
from integration_v2.test_local_ledger import deploy_writer, local_node
from tests_v2.test_v8_recovery_evidence import action, authority
from tests_v2.test_v8_recovery_outbox import state, tick
from tests_v2.test_v8_recovery_verifier import Clock, finish


def test_local_restore_outage_and_deep_reorganization(local_node, tmp_path):
    web3, ledger_artifact = local_node
    reader, signer = deploy_writer(web3, ledger_artifact)
    metadata = json.loads((ledger_artifact.parent.parent / "RecoveryRegistryV2.sol/RecoveryRegistryV2.json").read_text("utf-8"))
    factory = web3.eth.contract(abi=metadata["abi"], bytecode=metadata["bytecode"])
    admin, guardian = web3.eth.accounts[:2]
    deployed = web3.eth.wait_for_transaction_receipt(
        factory.constructor(reader.contract.address, admin, guardian, 1, 1).transact({"from": admin}))
    registry = web3.eth.contract(address=deployed["contractAddress"], abi=metadata["abi"])
    web3.eth.wait_for_transaction_receipt(registry.functions.setWriter(signer.address, True).transact({"from": admin}))
    provider, clock = HashProvider(), Clock()
    authenticator = authority()
    verifier = EnhancedRecoveryVerifier(tmp_path / "source.sqlite3", provider, authenticator, clock_ms=clock)
    transport = RecoveryRegistryTransport(web3.provider.endpoint_uri, signer.key, chain_id=web3.eth.chain_id,
                                          genesis=web3.to_hex(web3.eth.get_block(0)["hash"]), registry=registry.address,
                                          ledger=reader.contract.address, deployment_block=deployed["blockNumber"],
                                          algorithm=provider.algorithm)
    worker = ConfirmationOutbox(verifier, transport, enabled=True)
    worker.set_mode("normal")
    admission = action(incident="deep-reorganization")
    attempt = verifier.admit(admission)
    finish(verifier, clock, admission)
    assert worker.step() and state(verifier, attempt)["status"] == "prepared"
    original_nonce = web3.eth.get_transaction_count(signer.address)
    backup = copy_recovery_store(verifier.path, tmp_path / "backup.sqlite3")
    restored = copy_recovery_store(backup, tmp_path / "restored.sqlite3", restore=True)
    recovered = EnhancedRecoveryVerifier(restored, provider, authenticator, clock_ms=clock)
    worker = ConfirmationOutbox(recovered, transport, enabled=True)
    assert tick(worker, clock) and state(recovered, attempt)["reason"] == "security_hold"
    assert web3.eth.get_transaction_count(signer.address) == original_nonce
    assert registry.functions.recoveryConfirmation(digest_ref(_tagged(attempt))).call()[0] == 0
    worker.set_mode("drain")
    healthy = transport.web3
    # Bind but do not listen on this disposable loopback port to cause a real RPC connection failure.
    with socket.socket() as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        rejected = f"http://127.0.0.1:{unavailable.getsockname()[1]}"
        transport.web3 = Web3(Web3.HTTPProvider(rejected, request_kwargs={"timeout": 4}, exception_retry_configuration=None))
        assert tick(worker, clock) and state(recovered, attempt)["reason"] == "rpc_unavailable"
    transport.web3 = healthy
    recovered_at = monotonic()
    snapshot = web3.provider.make_request("evm_snapshot", [])["result"]
    sleep(2)
    assert tick(worker, clock) and state(recovered, attempt)["status"] == "submitted"
    assert tick(worker, clock) and state(recovered, attempt)["status"] == "included"
    for _ in range(2):
        web3.provider.make_request("evm_mine", [])
    assert tick(worker, clock) and state(recovered, attempt)["status"] == "finalized"
    recovery_elapsed = monotonic() - recovered_at
    assert recovery_elapsed <= 30
    previous = json.loads(state(recovered, attempt)["receipt"])
    assert len(registry.events.RecoveryConfirmed().get_logs(from_block=deployed["blockNumber"])) == 1
    assert web3.eth.get_transaction_count(signer.address) == original_nonce + 1
    assert web3.provider.make_request("evm_revert", [snapshot])["result"]
    web3.provider.make_request("evm_increaseTime", [3])
    assert "result" in web3.provider.make_request("hardhat_mine", ["0x23"])
    assert tick(worker, clock) and state(recovered, attempt)["reason"] == "deep_reorganization"
    assert registry.functions.recoveryConfirmation(digest_ref(_tagged(attempt))).call()[0] == 0
    assert not registry.events.RecoveryConfirmed().get_logs(from_block=deployed["blockNumber"])
    with recovered._read() as db:
        assert db.execute("SELECT COUNT(*) FROM v8_confirmation_observation WHERE reason='send_intent'").fetchone()[0] == 1
    assert web3.eth.get_transaction_count(signer.address) == original_nonce
    if os.environ.get("CF_V8_FAULT_RECEIPT"):
        evidence = {"receipt_before_deep_reorganization": previous, "rpc_recovery_seconds": recovery_elapsed,
                    "post_reorg_head": web3.eth.block_number, "retained_application_submissions": 1,
                    "canonical_writes_after_deep_reorganization": 0, "status": state(recovered, attempt)["reason"]}
        Path(os.environ["CF_V8_FAULT_RECEIPT"]).write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
