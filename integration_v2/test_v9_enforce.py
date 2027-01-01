"""Screen real transactions against a disposable Hardhat node."""

import asyncio
import json
import sqlite3
from contextlib import closing
from time import time

import httpx
import pytest
from eth_account import Account

from cf_v2.canonical import parse_json
from cf_v2.flags import MonitorMode, load_flags
from cf_v2.tx_firewall.abi_registry import runtime_digest
from cf_v2.tx_firewall.approval import ApprovalError, ApprovalSigner, ApprovalWorkflow
from cf_v2.tx_firewall.approval import Enrollment as ApprovalEnrollment
from cf_v2.tx_firewall.enforce import OwnerGrant, enrollment_digest
from cf_v2.tx_firewall.guardian import AuthorityReview
from cf_v2.tx_firewall.launch import monitor_app
from cf_v2.tx_firewall.operations import ControlledActions, operations_digest
from integration_v2.test_local_ledger import local_node  # noqa: F401
from integration_v2.test_v9_local import deploy
from tests_v2.test_v9_approval import APPROVER, OPERATOR, Projection
from tests_v2.test_v9_policy import REVISION, action, evidence
from tests_v2.test_v9_proxy import HEADERS, PROXY, TOKEN, rpc
from tests_v2.test_v9_rules import policy_config


def grant_claims(digest):
    return {'aud': 'chainforensics-v9-disposable-enforce', 'enrollment': digest,
            'scope': 'screen_submission', 'generation': 1, 'expires': int(time()) + 60}


def test_owner_grant_rejects_wrong_scope_expiry_and_signature(tmp_path):
    owner = ApprovalSigner.from_seed('owner', b'\x99' * 32)
    outsider = ApprovalSigner.from_seed('owner', b'\x98' * 32)
    path = tmp_path / 'owner-grant'
    grant = OwnerGrant(path, owner.public.export_key(format='raw').hex(), 'deployment-a')
    claims = grant_claims('deployment-a')
    assert grant.current() is None
    for invalid in (claims | {'scope': 'revoke_approval'}, claims | {'expires': 0},
                    claims | {'enrollment': 'deployment-b'}, claims | {'generation': True}):
        path.write_text(owner.sign(invalid))
        assert grant.current() is None
    path.write_text(outsider.sign(claims))
    assert grant.current() is None
    path.write_text(owner.sign(claims))
    assert grant.current() == 1


def build_firewall(node, tmp_path, registrations=None, *, additional_senders=(), rate_limit=4):
    accounts = [address.lower() for address in node.eth.accounts]
    denied = accounts[2]
    references = {address: {'address_book': [], 'recent': []} for address in (*accounts, *additional_senders)}
    writer = Account.create()
    funding = node.eth.send_transaction({'from': node.eth.accounts[0], 'to': writer.address, 'value': 10**17})
    assert node.eth.wait_for_transaction_receipt(funding, timeout=4)['status'] == 1
    ledger = deploy(node, 'PolicyLedger', (node.eth.accounts[0], writer.address, 1), node.eth.accounts[0])
    data = {
        'deployment': 'enforce-fixture', 'chain_id': 31337, 'genesis': node.eth.get_block(0)['hash'].to_0x_hex(),
        'senders': [*accounts, *additional_senders], 'managed': accounts, 'listen_port': 18546,
        'upstream': node.provider.endpoint_uri,
        'registry_version': 'fixture', 'registrations': registrations or {}, 'journal': str(tmp_path / 'journal.sqlite'),
        'rules': policy_config(deny={'target': [denied]}, rate_limit=rate_limit,
                               v6={'prefix': 4, 'suffix': 4, 'references': references}),
        'policy_ledger': {'address': ledger.address, 'admin': node.eth.accounts[0], 'writer': writer.address,
                          'abi': ledger.abi,
                          'runtime_sha512': runtime_digest(node.eth.get_code(ledger.address).to_0x_hex())},
    }
    config = tmp_path / 'enrollment.json'
    config.write_text(json.dumps(data))
    owner = ApprovalSigner.from_seed('owner', b'\x99' * 32)
    grant_path = tmp_path / 'owner-grant'
    claims = grant_claims(enrollment_digest(data))
    grant_path.write_text(owner.sign(claims))
    app, _ = monitor_app(config, {
        'V2_TX_FIREWALL': 'enforce', 'CF_V9_DISPOSABLE_ENFORCE': '1', 'CF_V9_CLIENT_TOKEN': TOKEN,
        'CF_V9_OWNER_GRANT': str(grant_path), 'CF_V9_OWNER_PUBLIC_KEY': owner.public.export_key(format='raw').hex(),
        'CF_V9_POLICY_LEDGER_WRITER_KEY': writer.key.to_0x_hex(),
    }, mode=MonitorMode.ENFORCE)
    return app, owner, grant_path, claims


async def wait_for_anchor(app):
    async with asyncio.timeout(4):
        while app.anchor_state == 'unverified':
            await asyncio.sleep(0.02)


def test_local_enforce_allows_authorized_and_holds_or_blocks_other_submissions(local_node, tmp_path):  # noqa: F811
    node, _ = local_node
    sender, allowed, denied = (address.lower() for address in node.eth.accounts[:3])
    app, owner, grant_path, claims = build_firewall(node, tmp_path)

    async def run():
        await app.start()
        try:
            await wait_for_anchor(app)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=PROXY, headers=HEADERS) as client:
                async def submit(target, **fields):
                    tx = {'from': sender, 'to': target, 'value': '0x1'} | fields
                    reply = await client.post('/', json=rpc('eth_sendTransaction', [tx]))
                    return reply.json()

                balance = node.eth.get_balance(node.eth.accounts[2])
                accepted = await submit(allowed)
                assert 'result' in accepted, accepted
                assert node.eth.wait_for_transaction_receipt(accepted['result'], timeout=4)['status'] == 1
                blocked = await submit(denied)
                assert blocked['error']['code'] == -32090 and blocked['error']['data']['reason'] == 'DENYLIST_MATCH'
                assert node.eth.get_balance(node.eth.accounts[2]) == balance
                unsupported = await submit(allowed, data='0x12345678')
                assert unsupported['error']['data']['reason'] == 'UNSUPPORTED_INTERACTION'
                malformed = await submit(allowed, value='broken')
                assert malformed['error']['code'] == -32091
                grant_path.write_text(owner.sign(claims | {'generation': 2}))
                unauthorized = await submit(allowed)
                assert unauthorized['error']['data']['reason'] == 'POLICY_UNAVAILABLE'
                read = await client.post('/', json=rpc('eth_chainId'))
                assert read.json()['result'] == '0x7a69'
        finally:
            await app.close()

    asyncio.run(run())
    with closing(app.journal._connect()) as database:
        entries = [parse_json(row[0]) for row in database.execute('SELECT payload FROM v9_decisions ORDER BY position')]
    assert entries[0]['action'] == 'activate_enforce'
    assert [(entry['action'], entry['enforcement_outcome']) for entry in entries[1:]] == [
        ('screen_submission', 'eligible'), ('dispatch_intent', 'eligible'), ('dispatch_result', 'forwarded'),
        ('screen_submission', 'blocked'), ('screen_submission', 'held'), ('screen_submission', 'held'),
        ('screen_submission', 'held'),
    ]
    assert app.journal.verify()[0] == len(entries)


def test_authorized_local_guardian_pause_and_wallet_revocation(local_node, tmp_path):  # noqa: F811
    node, _ = local_node
    admin, spender = node.eth.accounts[:2]
    guardian = Account.create()
    funding = node.eth.send_transaction({'from': admin, 'to': guardian.address, 'value': 10**17})
    assert node.eth.wait_for_transaction_receipt(funding, timeout=4)['status'] == 1
    pause = deploy(node, 'V9PauseFixture', (admin, guardian.address), admin, source='fixtures/V9PauseFixture.sol')
    token = deploy(node, 'V9AllowanceFixture', (), admin, source='fixtures/V9PauseFixture.sol')
    grant_tx = token.functions.approve(spender, 7).transact({'from': admin})
    assert node.eth.wait_for_transaction_receipt(grant_tx, timeout=4)['status'] == 1
    contracts = {contract.address: runtime_digest(node.eth.get_code(contract.address).to_0x_hex())
                 for contract in (pause, token)}
    app, owner, _, _ = build_firewall(node, tmp_path, {
        token.address.lower(): {'standard': 'erc20', 'runtime_sha512': contracts[token.address]},
    })
    projection = Projection()
    projection.record = evidence('drain_pattern', 'Critical', '0.95')
    expiration = int(time()) + 60
    enrollments = {
        'pause': ApprovalEnrollment('incident-1', REVISION, expiration, 'drain_pattern',
                                    action('guardian_pause', targets=[pause.address]), None),
        'revoke': ApprovalEnrollment('incident-1', REVISION, expiration, 'drain_pattern',
                                      action('revoke_approval', targets=[token.address], account=admin.lower(),
                                             spender=spender.lower()), APPROVER),
    }
    workflow = ApprovalWorkflow(app.journal, projection, owner, policy_version='ops-fixture', generation=1,
                                enrollments=enrollments, operators=[OPERATOR], guardian_enrolled=True)
    workflow.initialize()
    review = AuthorityReview(node.provider.endpoint_uri, workflow, contracts=contracts, wallet_accounts=[admin])
    digest = operations_digest(review, guardian.address, admin, pause.abi)
    path = tmp_path / 'operations-grant'
    claims = grant_claims(digest) | {'scope': 'controlled_operations'}
    path.write_text(owner.sign(claims))
    grant = OwnerGrant(path, owner.public.export_key(format='raw').hex(), digest, scope='controlled_operations')
    ops = ControlledActions(app, review, grant, flags=load_flags({'V2_GUARDIAN': 'on'}), guardian_key=guardian.key,
                            admin=admin, guardian_abi=pause.abi)
    item = workflow.assess('revoke', OPERATOR)
    proposal = item['proposal_id']
    display = workflow.view(proposal, APPROVER)['display_digest']

    async def run():
        await app.start()
        try:
            await wait_for_anchor(app)
            with pytest.raises(ApprovalError, match='APPROVAL_NOT_CONSUMED'):
                await ops.revoke(proposal, admin, OPERATOR)
            assert token.functions.allowance(admin, spender).call() == 7
            path.write_text(owner.sign(claims | {'expires': 0}))
            with pytest.raises(ApprovalError, match='OPERATION_AUTHORIZATION_UNAVAILABLE'):
                await ops.pause('pause', OPERATOR)
            assert not pause.functions.paused().call()
            path.write_text(owner.sign(claims))
            signed = workflow.issue(proposal, APPROVER, display)['token']
            workflow.confirm(proposal, APPROVER, display, signed)
            with pytest.raises(ApprovalError, match='EVIDENCE_STALE'):
                projection.record = projection.record | {'revision_id': 'superseded'}
                await ops.revoke(proposal, admin, OPERATOR)
            projection.record = projection.record | {'revision_id': REVISION}
            result = await ops.revoke(proposal, admin, OPERATOR)
            assert result['status'] == 'submitted', result
            assert node.eth.wait_for_transaction_receipt(result['transaction'], timeout=4)['status'] == 1
            assert token.functions.allowance(admin, spender).call() == 0
            renewed = token.functions.approve(spender, 7).transact({'from': admin})
            assert node.eth.wait_for_transaction_receipt(renewed, timeout=4)['status'] == 1
            with pytest.raises(ApprovalError, match='OPERATION_ALREADY_RESERVED'):
                await ops.revoke(proposal, admin, OPERATOR)
            assert token.functions.allowance(admin, spender).call() == 7
            result = await ops.pause('pause', OPERATOR)
            assert result['status'] == 'submitted', result
            assert node.eth.wait_for_transaction_receipt(result['transaction'], timeout=4)['status'] == 1
            assert pause.functions.paused().call()
        finally:
            await app.close()

    asyncio.run(run())
    with closing(app.journal._connect()) as database:
        assert database.execute('SELECT count(*) FROM v9_controlled_intents').fetchone() == (2,)
    assert app.journal.verify()[0] >= 7


def test_enforce_admission_and_eight_overlapping_clients(local_node, tmp_path):  # noqa: F811
    node, _ = local_node
    managed, allowed, denied = node.eth.accounts[:3]
    raw_signer = Account.create()
    funding = node.eth.send_transaction({'from': managed, 'to': raw_signer.address, 'value': 10**17})
    assert node.eth.wait_for_transaction_receipt(funding, timeout=4)['status'] == 1
    raw_tx = raw_signer.sign_transaction({'to': allowed, 'value': 1, 'nonce': 0, 'gas': 21_000,
                                          'gasPrice': 10**10, 'chainId': 31337})
    app, _, _, _ = build_firewall(node, tmp_path, additional_senders=(raw_signer.address.lower(),), rate_limit=20)
    request = rpc('eth_sendTransaction', [{'from': managed, 'to': allowed, 'value': '0x1'}])
    raw_request = rpc('eth_sendRawTransaction', [raw_tx.raw_transaction.to_0x_hex()], request_id=2)
    balances = [node.eth.get_balance(address) for address in (allowed, denied)]

    async def run():
        await app.start()
        try:
            await wait_for_anchor(app)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=PROXY, headers=HEADERS) as client:
                with closing(sqlite3.connect(app.journal.path, timeout=0)) as writer:
                    writer.execute('BEGIN IMMEDIATE')
                    reply = await client.post('/', json=request)
                    assert reply.json()['error']['data']['reason'] == 'JOURNAL_UNAVAILABLE'
                assert node.eth.get_balance(allowed) == balances[0]
                requests = [request | {'id': index} for index in (3, 4, 5)] + [raw_request]
                requests += [rpc('eth_blockNumber', request_id=index) for index in (6, 7, 8)]
                requests += [rpc('eth_sendTransaction', [{'from': managed, 'to': denied, 'value': '0x1'}],
                                 request_id=9)]
                replies = [reply.json() for reply in await asyncio.gather(
                    *(client.post('/', json=payload) for payload in requests))]
                assert all('result' in item for item in replies[:7]), replies
                assert replies[7]['error']['code'] == -32090
                for item in replies[:4]:
                    assert node.eth.get_transaction_receipt(item['result'])['status'] == 1
        finally:
            await app.close()

    asyncio.run(run())
    assert node.eth.get_balance(allowed) == balances[0] + 4
    assert node.eth.get_balance(denied) == balances[1]
