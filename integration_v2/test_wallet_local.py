"""Wallet watcher qualification against a disposable Hardhat node and V2 ledger."""

import json
import multiprocessing
import signal
import time
from collections import Counter

import httpx
import pytest
from starlette.applications import Starlette

from cf_v2.flags import Flags, Switch
from cf_v2.gateway.app import Gateway, Settings
from cf_v2.gateway.auth import Credentials, SigningKey
from cf_v2.gateway.evidence import Evidence
from cf_v2.hash_provider import HashProvider
from cf_v2.ledger_client import Web3AnchorTransport, digest_ref
from cf_v2.live_service import ALERT_PATH, ALERT_ROUTE, LiveService, stream_route
from cf_v2.logging_strategy import EvidenceLogger, Synchronous
from cf_v2.migration import migrate_up
from cf_v2.wallet_watcher import hex_value
from integration_v2.test_local_ledger import deploy_writer, local_node
from tests_v2.test_gateway import listening


def request(web3, method, params=()):
    response = web3.provider.make_request(method, list(params))
    assert "error" not in response, method
    return response["result"]


def send_signed(web3, signer, to, value):
    tx = signer.sign_transaction({
        "to": to, "value": value, "nonce": web3.eth.get_transaction_count(signer.address),
        "gas": 21000, "gasPrice": web3.eth.gas_price, "chainId": web3.eth.chain_id,
    })
    return web3.eth.send_raw_transaction(tx.raw_transaction)


def test_wallet_live_contract_operator_and_gateway(local_node, tmp_path, monkeypatch):
    web3, artifact = local_node
    reader, signer = deploy_writer(web3, artifact)
    ledger = reader.contract
    admin, _, outsider, recipient = web3.eth.accounts[:4]
    provider = HashProvider()
    evidence_path = tmp_path / "wallet-evidence.sqlite3"
    migrate_up(evidence_path, provider)
    transport = Web3AnchorTransport(reader, signer.key)
    logger = EvidenceLogger(evidence_path, provider, transport, Synchronous())
    env = {
        "CF_V2_LEDGER_CHAIN_ID": str(web3.eth.chain_id), "CF_V2_LEDGER_ADDRESS": ledger.address,
        "CF_V2_LEDGER_ARTIFACT": str(artifact), "CF_V2_LEDGER_RPC_URL": web3.provider.endpoint_uri,
        "CF_GATEWAY_LEDGER_SIGNER": signer.key,
        "CF_GATEWAY_EVIDENCE_DB": str(evidence_path), "CF_V6_WALLET_DB": str(tmp_path / "wallet.sqlite3"),
        "CF_V5_ALERT_DB": str(tmp_path / "alerts.sqlite3"),
        "CF_V6_WALLET_CONFIG": json.dumps({
            "chain_id": web3.eth.chain_id, "genesis": hex_value(web3.eth.get_block(0)["hash"]),
            "start": reader.deployment_block, "contracts": {ledger.address: {"deployment": reader.deployment_block}},
            "operator": signer.address, "confirmations": 2, "reconcile_blocks": 2,
            "low_gas": web3.to_wei(0.9, "ether"), "balance_drop": 100,
            "watched": {signer.address: {"denylist": [ledger.address], "assets": {"native": {"outflow": 10**17}}}},
        }),
    }
    service = LiveService(Flags(wallet_watch=Switch.ON, alerts=Switch.ON), env, Evidence(logger))
    watcher = service.wallet
    findings = []

    def collect(event):
        findings.append(event)

    logger.accept("pending-fixture", {"fixture": "pending before anchoring"})
    watcher.step()
    watcher.deliver(collect)
    assert findings == []
    published = []
    original_publish = transport.publish
    original_outcome = transport.outcome

    def publish(transaction):
        published.append(transaction.transaction_hash)
        original_publish(transaction)

    def delayed_outcome(transaction, operation):
        if len(published) < 2:
            return None
        return original_outcome(transaction, operation)

    with monkeypatch.context() as patch:
        patch.setattr(transport, "publish", publish)
        patch.setattr(transport, "outcome", delayed_outcome)
        logger.run_ready()
    assert len(published) == 2 and published[0] == published[1]
    request(web3, "evm_mine")
    watcher.step()
    watcher.deliver(collect)
    assert [event.type for event in findings] == ["wallet_writer_granted"]

    request(web3, "evm_setAutomine", [False])
    rejected = ledger.functions.pause().transact({"from": outsider, "gas": 100000})
    request(web3, "evm_mine")
    request(web3, "evm_setAutomine", [True])
    assert web3.eth.get_transaction_receipt(rejected)["status"] == 0
    ledger.functions.setWriter(outsider, True).transact({"from": admin})
    ledger.functions.setWriter(outsider, False).transact({"from": admin})

    operator_tx = send_signed(web3, signer, recipient, web3.to_wei(0.2, "ether"))
    watcher.step()
    watcher.deliver(collect)
    assert not any(event.details.tx_hash == hex_value(operator_tx) for event in findings)
    web3.eth.send_transaction({"from": admin, "to": signer.address, "value": web3.to_wei(0.3, "ether")})
    request(web3, "evm_mine")
    watcher.step()
    watcher.deliver(collect)
    assert Counter(event.type for event in findings) == {
        "wallet_writer_granted": 2, "wallet_writer_revoked": 1, "wallet_unauthorized_contract_rejected": 1,
        "wallet_unexpected_operator_tx_possible_key_compromise": 1, "wallet_unexpected_balance_drop": 1,
        "wallet_low_gas_balance": 1, "wallet_gas_balance_recovered": 1, "wallet_large_outflow": 1,
    }
    unexpected = next(event for event in findings if event.type.endswith("possible_key_compromise"))
    assert unexpected.layer == "wallet" and unexpected.severity == "critical"
    assert unexpected.details.tx_hash == hex_value(operator_tx)

    for event in (*findings, unexpected):
        service.persist_one(event, detected=0)
    logger.run_ready()
    assert len(logger.commitments()) == len(findings) + 1
    assert all(item.state == "confirmed" for item in logger.commitments())
    assert reader.snapshot().head.digest.algorithm == "sha512"
    request(web3, "evm_mine")
    restarted = LiveService(service.flags, env, Evidence(logger)).wallet
    for _ in range(3):
        restarted.step()
        restarted.deliver(lambda _: pytest.fail("Authorized anchoring recursively generated a detection"))
    matching_alert, = [group for group in service.store.snapshot() if group.detection_type == unexpected.type]
    assert matching_alert.count == 1 and matching_alert.evidence_sample == unexpected.id

    now = int(time.time())
    credentials = Credentials("wallet-test", "wallet-test", SigningKey("active", bytes(range(64)), now - 1, now + 300))
    origin = "https://wallet.test"
    capability = "v6-local-stream-capability"
    with listening(Starlette(routes=[stream_route(service.store.path, capability)])) as upstream:
        gateway = Gateway(Settings("monitor", upstream, origin, frozenset(), credentials), Evidence(logger),
                          streams=(ALERT_ROUTE,), stream_key=capability)
        with listening(gateway.app) as endpoint:
            headers = {"Host": "wallet.test"}
            assert httpx.get(endpoint + ALERT_PATH, headers=headers).status_code == 401
            assert httpx.get(upstream + ALERT_PATH).status_code == 403
            token = credentials.issue("wallet-reader", {"read"})
            with httpx.stream("GET", endpoint + ALERT_PATH,
                              headers=headers | {"Authorization": f"Bearer {token}"}) as response:
                assert response.status_code == 200
                assert unexpected.id in next(response.iter_lines())

    # A confirmed V2 head entry absent from the application database must persist
    # for the configured grace interval before a mismatch is reported.
    ledger.functions.setWriter(outsider, True).transact({"from": admin})
    ledger_head = reader.snapshot().head
    algorithm, hi, lo = digest_ref(provider.evidence({"fixture": "independent local anchor"})[0])
    ledger.functions.anchorEvent(hi, lo, digest_ref(ledger_head.digest), algorithm).transact({"from": outsider})
    request(web3, "evm_mine")
    request(web3, "evm_mine")
    cutoff = len(findings)
    restarted.step()
    restarted.deliver(collect)
    assert Counter(event.type for event in findings[cutoff:]) == {
        "wallet_writer_granted": 1, "wallet_confirmed_head_mismatch": 1,
    }


def test_wallet_live_reorg_recovers_after_process_kill(local_node, tmp_path):
    from cf_v2.wallet_detectors import WalletDetectors
    from cf_v2.wallet_watcher import RPC, Unavailable, WalletWatcher, WatchConfig

    web3, _ = local_node
    sender, recipient = web3.eth.accounts[:2]
    policy = WatchConfig.model_validate_json(json.dumps({
        "chain_id": web3.eth.chain_id, "genesis": hex_value(web3.eth.get_block(0)["hash"]),
        "watched": {sender: {"assets": {"native": {"outflow": 100}}}},
        "confirmations": 1, "retries": 1, "backoff_seconds": 0.01,
    }))
    path = tmp_path / "watch.sqlite3"
    rpc = RPC(web3.provider.endpoint_uri, policy)
    watcher = WalletWatcher(path, policy, rpc, WalletDetectors(policy, rpc))
    snapshot = request(web3, "evm_snapshot")
    orphan = web3.eth.send_transaction({"from": sender, "to": recipient, "value": 500})

    context = multiprocessing.get_context("fork")
    ready = context.Event()

    def worker():
        child_rpc = RPC(web3.provider.endpoint_uri, policy)
        child = WalletWatcher(path, policy, child_rpc, WalletDetectors(policy, child_rpc))
        child.step()
        ready.set()
        signal.pause()

    process = context.Process(target=worker)
    process.start()
    try:
        assert ready.wait(15)
    finally:
        if process.is_alive():
            process.kill()
        process.join(5)
    assert process.exitcode == -signal.SIGKILL
    findings = []
    watcher.deliver(findings.append)
    assert [event.details.tx_hash for event in findings] == [hex_value(orphan)]
    assert request(web3, "evm_revert", [snapshot])
    replacement = web3.eth.send_transaction({"from": sender, "to": recipient, "value": 600})
    offline = RPC("http://127.0.0.1:1", policy)
    with pytest.raises(Unavailable, match="rpc_unavailable"):
        WalletWatcher(path, policy, offline, WalletDetectors(policy, offline)).step()
    watcher.step()
    watcher.deliver(findings.append)
    watcher.step()
    watcher.deliver(findings.append)
    assert [event.type for event in findings] == [
        "wallet_large_outflow", "wallet_observation_orphaned", "wallet_large_outflow",
    ]
    assert findings[1].details.related_event == findings[0].id
    assert findings[2].details.tx_hash == hex_value(replacement)
