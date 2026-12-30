"""Disposable chain evidence and bounded Slice 5 timing measurements."""

import asyncio
import json
import math
import os
from dataclasses import replace
from pathlib import Path
from statistics import median
from time import monotonic, sleep
from types import SimpleNamespace

import pytest
import httpx
from eth_account import Account

from cf_v2.flags import load_flags
from cf_v2.tx_firewall.abi_registry import AbiRegistry, runtime_digest
from cf_v2.tx_firewall.anchor import AnchorWorker, PolicyTransport
from cf_v2.tx_firewall.approval import ApprovalError, ApprovalSigner, ApprovalWorkflow, Enrollment
from cf_v2.tx_firewall.guardian import AuthorityReview
from cf_v2.tx_firewall.journal import DecisionJournal
from cf_v2.tx_firewall.proxy import LocalUpstream, MonitorProxy
from integration_v2.test_local_ledger import local_node  # noqa: F401
from tests_v2.test_v9_approval import APPROVER, OPERATOR, Projection
from tests_v2.test_v9_journal import record
from tests_v2.test_v9_policy import REVISION, action, evidence
from tests_v2.test_v9_proxy import HEADERS, PROXY, rpc as envelope
from tests_v2.test_v9_rules import ENROLL


def deploy(node, name, args, sender, *, source=None):
    workspace = Path(os.environ['CF_V2_CONTRACT_WORKSPACE'])
    artifact = workspace / 'artifacts_v2/contracts_v2' / (source or f'{name}.sol') / f'{name}.json'
    contents = json.loads(artifact.read_text())
    tx = node.eth.contract(abi=contents['abi'], bytecode=contents['bytecode']).constructor(*args).transact({'from': sender})
    receipt = node.eth.wait_for_transaction_receipt(tx, timeout=4)
    assert receipt['status'] == 1
    return node.eth.contract(address=receipt['contractAddress'], abi=contents['abi'])


def rpc(node, method, params=()):
    response = node.provider.make_request(method, list(params))
    assert 'error' not in response, (method, response.get('error'))
    return response['result']


@pytest.fixture
def live(local_node, tmp_path):  # noqa: F811
    node, _ = local_node
    admin = node.eth.accounts[0]
    writer = Account.create()
    tx = node.eth.send_transaction({'from': admin, 'to': writer.address, 'value': 10**17})
    assert node.eth.wait_for_transaction_receipt(tx, timeout=4)['status'] == 1
    ledger = deploy(node, 'PolicyLedger', (admin, writer.address, 1), admin)
    enrollment = replace(ENROLL, genesis=node.eth.get_block(0)['hash'].to_0x_hex())
    journal = DecisionJournal(tmp_path / 'local.sqlite3', enrollment, enrollment.principal)
    transport = PolicyTransport(node.provider.endpoint_uri, writer.key, scope=journal.scope,
                                address=ledger.address, abi=ledger.abi, admin=admin, writer=writer.address,
                                runtime_sha512=runtime_digest(node.eth.get_code(ledger.address).to_0x_hex()),
                                algorithm=journal.provider.algorithm)
    worker = AnchorWorker(journal, transport)
    return SimpleNamespace(node=node, ledger=ledger, journal=journal, worker=worker, transport=transport)


def test_actual_chain_anchor_recovery_and_canonical_fork(live, monkeypatch):
    item = record(live, critical=True)
    assert live.worker.step() == 'prepared'
    fork = rpc(live.node, 'evm_snapshot')
    publish = live.transport.publish

    def lose_ack(commitment, pending, head):
        from requests import ConnectionError

        publish(commitment, pending, head)
        raise ConnectionError()

    with monkeypatch.context() as patch:
        patch.setattr(live.transport, 'publish', lose_ack)
        assert live.worker.step() == 'degraded'
    recovered = AnchorWorker(live.journal, live.transport)
    assert recovered.step() == 'included'
    assert rpc(live.node, 'evm_revert', [fork])
    assert recovered.step() == 'reorganization_correction'
    assert recovered.step() == 'submitted'
    assert recovered.step() == 'included'
    rpc(live.node, 'hardhat_mine', ['0x2'])
    assert recovered.step() == 'finalized'
    assert recovered.step() == 'idle'
    events = live.ledger.events.DecisionAnchored().get_logs(from_block=0)
    assert len(events) == 1
    event = events[0]
    assert event['args']['position'] == 1
    assert (event['args']['evidence']['hi'] + event['args']['evidence']['lo']).hex() == item['digest'].split(':')[1]
    assert live.node.eth.get_block(event['blockNumber'])['hash'] == event['blockHash']


def test_prepared_bytes_are_reused_only_for_exact_inputs(live, monkeypatch):
    from dataclasses import replace

    from cf_v2.tx_firewall.anchor import ChainConflict

    record(live, critical=True)
    signer_type = type(live.transport.signer)
    sign = signer_type.sign_transaction
    calls = []

    def counted(signer, transaction):
        calls.append(transaction['nonce'])
        return sign(signer, transaction)

    monkeypatch.setattr(signer_type, 'sign_transaction', counted)
    assert live.worker.step() == 'prepared'
    _, _, _, rows = live.worker._rows()
    row = dict(rows[0])
    item = live.worker._commitment(row)
    head, _, _ = live.transport.sample()
    with pytest.raises(ChainConflict, match='PREPARED_TRANSACTION_MISMATCH'):
        live.transport.publish(item, row | {'raw': b'altered'}, head)
    assert len(calls) == 1 and live.ledger.functions.position().call() == 0
    assert live.transport.prepare(replace(item, position=2), row['nonce'], row['fee']) != (row['tx'], row['raw'])
    assert len(calls) == 2
    restarted = PolicyTransport(live.node.provider.endpoint_uri, live.transport.signer.key,
                                scope=live.journal.scope, address=live.ledger.address, abi=live.ledger.abi,
                                admin=live.transport.binding['admin'], writer=live.transport.binding['writer'],
                                runtime_sha512=live.transport.binding['runtime'], algorithm=live.journal.provider.algorithm)
    assert AnchorWorker(live.journal, restarted).step() == 'submitted'
    assert len(calls) == 3 and live.ledger.functions.position().call() == 1


def test_actual_chain_anchor_tick_budget(live):
    node = live.node
    rpc(node, 'evm_setAutomine', [False])
    rpc(node, 'evm_setIntervalMining', [1000])
    start = monotonic()
    starts, durations = {}, {}
    max_step = 0
    try:
        while monotonic() - start < 18 and len(durations) < 5:
            index = len(starts)
            if index < 5 and monotonic() - start >= index:
                starts[index + 1] = monotonic()
                record(live, f'timed-{index}', critical=True)
            invoked = monotonic()
            state = live.worker.step()
            max_step = max(max_step, monotonic() - invoked)
            assert state not in {'hold', 'degraded', 'unavailable'}
            if state == 'finalized':
                position = len(durations) + 1
                durations[position] = monotonic() - starts[position]
            sleep(.04)
    finally:
        rpc(node, 'evm_setIntervalMining', [0])
        rpc(node, 'evm_setAutomine', [True])
    assert len(durations) == 5 and not live.worker.health()['pending']
    values = sorted(durations.values())
    p95 = values[math.ceil(len(values) * .95) - 1]
    p99 = values[math.ceil(len(values) * .99) - 1]
    print(f'anchor finality n={len(values)} at 1 decision/s and 1 s blocks, '
          f'median={median(values):.3f}s p95={p95:.3f}s p99={p99:.3f}s max={max(values):.3f}s '
          f'max_worker_step={max_step:.3f}s errors=0')
    assert p95 <= 10 and max(values) <= 20


def test_anchor_background_read_overhead(live):
    async def run():
        enrollment = replace(ENROLL, genesis=live.journal.scope['genesis'],
                             managed=frozenset(address.lower() for address in live.node.eth.accounts))
        upstream = LocalUpstream(live.node.provider.endpoint_uri)
        proxy = MonitorProxy(upstream, enrollment, AbiRegistry('fixture', {}), b'127.0.0.1:18546',
                             journal=live.journal)
        await proxy.start()
        try:
            transport = httpx.ASGITransport(app=proxy, client=('127.0.0.1', 10001))
            async with httpx.AsyncClient(base_url=PROXY, transport=transport, headers=HEADERS) as client:
                async def sample():
                    times = []
                    for request in range(40):
                        before = monotonic()
                        response = await client.post('/', json=envelope('eth_blockNumber', request_id=request))
                        times.append((monotonic() - before) * 1000)
                        assert response.json()['id'] == request and 'result' in response.json()
                    return times

                await client.post('/', json=envelope('eth_chainId'))
                baseline = await sample()
                record(live, 'overhead', critical=True)
                started = asyncio.Event()

                async def advance():
                    started.set()
                    for expected in ('prepared', 'submitted', 'included'):
                        assert await asyncio.to_thread(live.worker.step) == expected

                busy = asyncio.create_task(advance())
                await asyncio.wait_for(started.wait(), 2)
                active = await sample()
                await asyncio.wait_for(busy, 6)
                overhead = sorted(with_anchor - direct for with_anchor, direct in zip(active, baseline, strict=True))
                p95, p99 = overhead[math.ceil(len(overhead) * .95) - 1], overhead[math.ceil(len(overhead) * .99) - 1]
                print(f'anchor-overhead loopback read-only n={len(overhead)} per arm '
                      f'median={median(overhead):.3f}ms p95={p95:.3f}ms p99={p99:.3f}ms '
                      f'max={max(overhead):.3f}ms errors=0')
                assert p95 <= 15 and p99 <= 40
        finally:
            proxy.worker.cancel()
            await asyncio.gather(proxy.worker, return_exceptions=True)
            await upstream.session.aclose()
    asyncio.run(run())


def test_guardian_fixture_pause_is_scope_and_evidence_bound(local_node, tmp_path):  # noqa: F811
    node, _ = local_node
    admin, guardian, guest = node.eth.accounts[:3]
    target = deploy(node, 'V9PauseFixture', (admin, guardian), admin, source='fixtures/V9PauseFixture.sol')
    from datetime import datetime, timezone

    now = int(datetime.now(timezone.utc).timestamp())
    enrollment = replace(ENROLL, genesis=node.eth.get_block(0)['hash'].to_0x_hex())
    journal = DecisionJournal(tmp_path / 'guardian.sqlite3', enrollment, enrollment.principal)
    projection = Projection()
    projection.record = evidence('drain_pattern', 'Critical', '0.95')
    entry = Enrollment('incident-1', REVISION, now + 300, 'drain_pattern',
                       action('guardian_pause', targets=[target.address]), None)
    workflow = ApprovalWorkflow(journal, projection, ApprovalSigner.from_seed('issuer', os.urandom(32)),
                                policy_version='fixture', generation=1, enrollments={'pause': entry},
                                operators=[OPERATOR], guardian_enrolled=True)
    workflow.initialize()
    review = AuthorityReview(node.provider.endpoint_uri, workflow, wallet_accounts=(),
                             contracts={target.address: runtime_digest(node.eth.get_code(target.address).to_0x_hex())})
    flags = load_flags({'V2_GUARDIAN': 'on'})
    inputs = {'guardian': guardian, 'admin': admin, 'abi': target.abi, 'flags': flags, 'disposable': True}
    with pytest.raises(ApprovalError, match='GUARDIAN_DISABLED'):
        review.pause_fixture('pause', **(inputs | {'flags': load_flags({})}))
    with pytest.raises(ApprovalError, match='GUARDIAN_SCOPE_UNAUTHORIZED'):
        review.pause_fixture('pause', **(inputs | {'guardian': guest}))
    projection.record = projection.record | {'revision_id': 'newer'}
    with pytest.raises(ApprovalError, match='EVIDENCE_STALE'):
        review.pause_fixture('pause', **inputs)
    projection.record = projection.record | {'revision_id': REVISION}
    pause = review.pause_fixture('pause', **inputs)
    tx = node.eth.send_transaction({'from': pause.sender, 'to': pause.target, 'data': pause.data, 'value': pause.value})
    assert node.eth.wait_for_transaction_receipt(tx, timeout=4)['status'] == 1
    assert target.functions.paused().call()
    assert not hasattr(review, 'publish')


def test_wallet_authority_is_rechecked_without_dispatch(local_node, tmp_path):  # noqa: F811
    node, _ = local_node
    owner, spender, other = node.eth.accounts[:3]
    target = deploy(node, 'V9AllowanceFixture', (), owner, source='fixtures/V9PauseFixture.sol')
    receipt = node.eth.wait_for_transaction_receipt(target.functions.approve(spender, 7).transact({'from': owner}))
    assert receipt['status'] == 1
    enrollment = replace(ENROLL, genesis=node.eth.get_block(0)['hash'].to_0x_hex())
    journal = DecisionJournal(tmp_path / 'wallet.sqlite3', enrollment, enrollment.principal)
    projection = Projection()
    now = [2_000_000_000]
    action_def = action('revoke_approval', targets=[target.address], account=owner.lower(), spender=spender.lower())
    entry = Enrollment('incident-1', REVISION, now[0] + 900, 'drain_pattern', action_def, APPROVER)
    workflow = ApprovalWorkflow(journal, projection, ApprovalSigner.from_seed('issuer', os.urandom(32)),
                                policy_version='wallet-fixture', generation=1, enrollments={'revocation': entry},
                                operators=[OPERATOR], clock=lambda: now[0])
    workflow.initialize()
    review = AuthorityReview(node.provider.endpoint_uri, workflow, wallet_accounts=(owner,),
                             contracts={target.address: runtime_digest(node.eth.get_code(target.address).to_0x_hex())})
    identity = workflow.assess('revocation', OPERATOR)['proposal_id']
    display = workflow.view(identity, APPROVER)['display_digest']
    token = workflow.issue(identity, APPROVER, display)['token']
    with pytest.raises(ApprovalError, match='APPROVAL_NOT_CONSUMED'):
        review.revocation(identity, owner)
    workflow.confirm(identity, APPROVER, display, token)
    with pytest.raises(ApprovalError, match='WALLET_ACTION_MISMATCH'):
        review.revocation(identity, other)
    current = review.revocation(identity, owner)
    assert current['execution'] == 'disabled' and target.functions.allowance(owner, spender).call() == 7
    projection.record = projection.record | {'revision_id': 'newer'}
    with pytest.raises(ApprovalError, match='EVIDENCE_STALE'):
        review.revocation(identity, owner)
    projection.record = projection.record | {'revision_id': REVISION}
    now[0] += 300
    with pytest.raises(ApprovalError, match='TOKEN_EXPIRED'):
        review.revocation(identity, owner)
    now[0] -= 300
    receipt = node.eth.wait_for_transaction_receipt(target.functions.approve(spender, 0).transact({'from': owner}))
    assert receipt['status'] == 1
    with pytest.raises(ApprovalError, match='WALLET_AUTHORITY_UNAVAILABLE'):
        review.revocation(identity, owner)
