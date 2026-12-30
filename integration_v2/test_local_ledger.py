"""End-to-end V2 anchoring against the qualified loopback Hardhat network."""

import json
import os
import socket
import subprocess
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from web3 import Web3

from cf_v2.anchor_queue import AnchorOperation, AnchorQueue, PermanentAnchorError
from cf_v2.hash_chain import ChainHead, GENESIS, SQLiteHashChain
from cf_v2.hash_provider import HashProvider
from cf_v2.ledger_client import LedgerReader, Web3AnchorTransport
from cf_v2.logging_strategy import EvidenceLogger, MerkleBatched, SizeBatched, Synchronous, TimeBatched
from cf_v2.merkle import MerkleTree
from cf_v2.migration import migrate_up
from cf_v2.reconcile import reconcile
from cf_v2.verification_request import VerificationService
from cf_v2.verify_api import router_for
from scripts_v2.run_all import wait_for_node


@pytest.fixture
def local_node():
    workspace = Path(os.environ["CF_V2_CONTRACT_WORKSPACE"])
    contract_file = workspace / "artifacts_v2/contracts_v2/ForensicLedgerV2.sol/ForensicLedgerV2.json"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    rpc = f"http://127.0.0.1:{port}"
    with subprocess.Popen(
        ["node", str(workspace / "node_modules/hardhat/dist/src/cli.js"), "--config", "hardhat.v2.config.js",
         "node", "--hostname", "127.0.0.1", "--port", str(port)],
        cwd=workspace, env=os.environ | {"HARDHAT_DISABLE_TELEMETRY": "true"},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as node:
        try:
            wait_for_node(node, rpc)
            yield Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 5})), contract_file
        finally:
            if node.poll() is None:
                node.terminate()
                try:
                    node.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    node.kill()
                    node.wait()


def deploy_writer(web3, artifact):
    admin, guardian = web3.eth.accounts[:2]
    signer = web3.eth.account.create()
    web3.eth.wait_for_transaction_receipt(
        web3.eth.send_transaction({"from": admin, "to": signer.address, "value": web3.to_wei(1, "ether")})
    )
    definition = json.loads(artifact.read_text(encoding="utf-8"))
    deployer = web3.eth.contract(abi=definition["abi"], bytecode=definition["bytecode"])
    deployment = web3.eth.wait_for_transaction_receipt(deployer.constructor(admin, guardian, 1, 1).transact({"from": admin}))
    assert deployment["status"] == 1
    reader = LedgerReader(
        web3, deployment["contractAddress"], artifact, chain_id=31337, deployment_block=deployment["blockNumber"],
    )
    ledger = reader.contract
    web3.eth.wait_for_transaction_receipt(ledger.functions.setWriter(signer.address, True).transact({"from": admin}))
    return reader, signer


def test_local_ledger_queue_reconciliation_and_public_verification(local_node, tmp_path):
    web3, artifact = local_node
    reader, signer = deploy_writer(web3, artifact)
    ledger = reader.contract
    guardian = web3.eth.accounts[1]
    assert reader.snapshot().head == GENESIS
    with pytest.raises(ValueError, match="RPC chain"):
        LedgerReader(web3, ledger.address, artifact, chain_id=1, deployment_block=reader.deployment_block)
    provider = HashProvider()
    path = tmp_path / "v2.db"
    migrate_up(path, provider)
    transport = Web3AnchorTransport(reader, signer.key)
    queue = AnchorQueue(path, transport, sleeper=lambda _: None)
    store = SQLiteHashChain(path, provider)
    first_evidence = {"id": "first", "features": [None, 1.5]}
    first = store.append(first_evidence, expected_head=GENESIS)
    second = store.append({"id": "second"}, expected_head=ChainHead(first.position, first.digest))
    first_item = queue.enqueue(AnchorOperation("event", first.digest, None))
    second_item = queue.enqueue(AnchorOperation("event", second.digest, first.digest))
    tree = MerkleTree([first.evidence, second.evidence], provider)
    batch_item = queue.enqueue(AnchorOperation("batch", tree.root, None, 2))
    assert [queue.run_one(), queue.run_one(), queue.run_one(), queue.run_one()] == [
        first_item, second_item, batch_item, None,
    ]
    assert queue.enqueue(AnchorOperation("event", first.digest, None)) == first_item
    assert web3.eth.get_transaction_count(signer.address) == 3
    snapshot = reader.snapshot()
    assert snapshot.head == ChainHead(2, second.digest)
    assert snapshot.batch_head == (tree.root, 1, 2)
    assert snapshot.events[1].previous == first.digest
    assert reconcile(path, provider, reader) == ()

    app = FastAPI()
    app.include_router(router_for(VerificationService(reader=reader)))
    request = {"incident": first_evidence,
               "proof": {"kind": "anchored_merkle", "batch": 1, "event_position": 1, "path": tree.proof(0).to_dict()}}
    response = TestClient(app).post("/v2/verify", json=request)
    assert response.json() == {"valid": True, "algorithm": "sha512", "reason": "verified", "reference": "ledger"}
    deeper = LedgerReader(
        web3, ledger.address, artifact, chain_id=31337, deployment_block=reader.deployment_block, confirmations=2,
    )
    assert deeper.snapshot().batch_head == (None, 0, 0)
    web3.eth.wait_for_transaction_receipt(ledger.functions.pause().transact({"from": guardian}))
    assert deeper.snapshot().batch_head == (tree.root, 1, 2)
    third = store.append({"id": "third"}, expected_head=snapshot.head)
    third_item = queue.enqueue(AnchorOperation("event", third.digest, second.digest))
    with pytest.raises(PermanentAnchorError):
        queue.run_one()
    assert queue.state(third_item) == "failed"
    assert [(finding.status, finding.code) for finding in reconcile(path, provider, reader)] == [
        ("pending", "event_unanchored"),
    ]


def test_all_logging_strategies_on_approved_ledger(local_node, tmp_path):
    web3, artifact = local_node
    provider = HashProvider()
    expected = None
    for strategy in (Synchronous(), TimeBatched(10), SizeBatched(2), MerkleBatched(2)):
        reader, signer = deploy_writer(web3, artifact)
        path = tmp_path / f"{strategy.mode}.db"
        migrate_up(path, provider)
        now = 0
        logger = EvidenceLogger(path, provider, Web3AnchorTransport(reader, signer.key), strategy,
                                clock_ns=lambda: now)
        for index in range(3):
            now = index * 9
            logger.log(f"event-{index}", {"value": index})
        logger.finish()
        snapshot = reader.snapshot()
        digests = tuple(anchor.digest for anchor in snapshot.events)
        if expected is None:
            expected = digests
        assert digests == expected
        assert snapshot.head.position == 3
        assert reconcile(path, provider, reader) == ()
        assert all(commitment.state == "confirmed" for commitment in logger.commitments())
        if strategy.mode == MerkleBatched.mode:
            assert [(batch.first_event, batch.last_event) for batch in snapshot.batches] == [(1, 2), (3, 3)]
            assert web3.eth.get_transaction_count(signer.address) == 5
        else:
            assert snapshot.batches == ()
            assert web3.eth.get_transaction_count(signer.address) == 3


def test_gateway_denials_reach_the_approved_ledger(local_node, tmp_path):
    from time import monotonic, sleep, time

    from cf_v2.gateway.app import Gateway, Settings
    from cf_v2.gateway.auth import Credentials, SigningKey
    from cf_v2.gateway.evidence import Evidence

    web3, artifact = local_node
    reader, signer = deploy_writer(web3, artifact)
    provider = HashProvider()
    path = tmp_path / "gateway.db"
    migrate_up(path, provider)
    logger = EvidenceLogger(path, provider, Web3AnchorTransport(reader, signer.key), Synchronous())
    now = int(time())
    creds = Credentials("test", "test", SigningKey("active", bytes(range(64)), now - 1, now + 300))
    origin = "https://gateway.test"
    settings = Settings("monitor", "http://127.0.0.1:9", origin, frozenset(), creds)
    gateway = Gateway(settings, Evidence(logger))
    with TestClient(gateway.app, base_url=origin) as client:
        assert client.get("/api/dashboard/stats", headers={"Authorization": "Bearer fixture-invalid"}).status_code == 401
        until = monotonic() + 12
        while monotonic() < until:
            if any(entry.state == "confirmed" for entry in logger.commitments()):
                break
            sleep(.05)
        assert gateway.evidence.accepted == 1
        assert logger.unconfirmed_count(4096) == 0
        assert [entry.state for entry in logger.commitments()] == ["confirmed"]
        assert reader.snapshot().head.position == 1
    assert reconcile(path, provider, reader) == ()


def test_v5_rpc_findings_reach_the_approved_ledger(local_node, tmp_path):
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from cf_v2.flags import Flags, Switch
    from cf_v2.live_service import LiveService
    from cf_v2.monitoring import RPCConfig, RPCMonitor, RPCTelemetry
    from cf_v2.security_event import EventEntity

    web3, artifact = local_node
    reader, signer = deploy_writer(web3, artifact)
    provider = HashProvider()
    path = tmp_path / "v5-evidence.db"
    migrate_up(path, provider)
    logger = EvidenceLogger(path, provider, Web3AnchorTransport(reader, signer.key), Synchronous())
    service = LiveService(Flags(alerts=Switch.ON), {"CF_V5_ALERT_DB": str(tmp_path / "v5-alerts.sqlite3")},
                          SimpleNamespace(logger=logger))
    finding, = RPCMonitor(RPCConfig()).detect(RPCTelemetry(
        id="v5-isolated-privileged-observation", ts=datetime.now(timezone.utc),
        source=EventEntity(kind="ip", value="192.0.2.10"), kind="rpc_request", method="admin_nodeInfo",
    ))
    service.persist_one(finding, detected=0)
    assert service.store.snapshot()[0].evidence_sample == finding.id
    logger.run_ready()
    assert [entry.state for entry in logger.commitments()] == ["confirmed"]
    assert reader.snapshot().head.position == 1
    assert reconcile(path, provider, reader) == ()
