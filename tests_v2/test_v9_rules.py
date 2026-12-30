import asyncio
import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from time import monotonic

import httpx
import pytest

from cf_v2.tx_firewall.abi_registry import AbiRegistry, DecodedCall
from cf_v2.tx_firewall.decoder import Submission
from cf_v2.tx_firewall.journal import DecisionJournal, JournalUnavailable
from cf_v2.tx_firewall.launch import main
from cf_v2.tx_firewall.proxy import Enrollment, LocalUpstream, MonitorProxy
from cf_v2.tx_firewall.rate_limit import WINDOW_NS, Source
from cf_v2.tx_firewall.rules import RulePolicy, evaluate
from cf_v2.tx_firewall.simulation import Simulation, post_increase, simulate
from integration_v2.test_local_ledger import local_node  # noqa: F401
from tests_v2.test_v9_proxy import GENESIS, HEADERS, PROXY, SENDER, TARGET, TOKEN, answer, fixture, rpc

SPENDER = '0x' + 'ab' * 20
RECIPIENT = '0x1234' + '00' * 16 + 'abcd'
REFERENCE = '0x1234' + '11' * 16 + 'abcd'
ONE_END = '0x1234' + '22' * 16 + '9876'
U256 = 2**256 - 1
TX = Submission('before_node_signing', SENDER, TARGET, 0, b'', 0)
ENROLL = Enrollment('disposable', 31337, GENESIS, frozenset({SENDER}), frozenset({SENDER}), TOKEN.encode())
SOURCE = Source(ENROLL.deployment, ENROLL.chain_id, ENROLL.genesis, ENROLL.principal, SENDER)


def policy_config(**changes):
    return {
        'version': 'fixture-1', 'allow': {}, 'deny': {}, 'strict': [], 'allowance_caps': {TARGET: 100},
        'native_limit': 10, 'token_limits': {TARGET: 20}, 'rate_limit': 4, 'simulation': 'off',
        'v6': {'prefix': 4, 'suffix': 4,
               'references': {SENDER: {'address_book': [], 'recent': []}}},
    } | changes


def call(standard, operation, **args):
    return DecodedCall(standard, operation, tuple(args.items()), GENESIS, 'abi-fixture')


NATIVE = call('native', 'transfer', recipient=RECIPIENT, amount_wei=0)


@pytest.mark.parametrize(('changes', 'typed', 'value', 'count', 'allowance', 'sim', 'expected', 'reasons', 'faults'), [
    ({}, NATIVE, 10, 4, None, None, 'allow', ['NO_RULE_MATCH'], []),
    ({'deny': {'target': [TARGET]}}, NATIVE, 0, 1, None, None, 'block', ['DENYLIST_MATCH'], []),
    ({'strict': ['target']}, NATIVE, 0, 1, None, None, 'block', ['TARGET_NOT_ALLOWLISTED'], []),
    ({'strict': ['spender']}, call('erc20', 'approve', spender=SPENDER, amount=0), 0, 1, None, None,
     'block', ['SPENDER_NOT_ALLOWLISTED'], []),
    ({'strict': ['recipient']}, NATIVE, 0, 1, None, None, 'block', ['RECIPIENT_NOT_ALLOWLISTED'], []),
    ({}, call('erc20', 'approve', spender=SPENDER, amount=U256), 0, 1, None, None,
     'block', ['UNLIMITED_ALLOWANCE_UNKNOWN'], []),
    ({}, call('erc721', 'setApprovalForAll', operator=SPENDER, approved=True), 0, 1, None, None,
     'block', ['UNLIMITED_OPERATOR_UNKNOWN'], []),
    ({}, call('erc1155', 'setApprovalForAll', operator=SPENDER, approved=False), 0, 1, None, None,
     'allow', ['NO_RULE_MATCH'], []),
    ({}, call('erc20', 'approve', spender=SPENDER, amount=101), 0, 1, None, None,
     'block', ['OVERSIZED_ALLOWANCE_UNKNOWN'], []),
    ({}, call('erc20', 'approve', spender=SPENDER, amount=100), 0, 1, None, None,
     'allow', ['NO_RULE_MATCH'], []),
    ({'allowance_caps': {}}, call('erc20', 'approve', spender=SPENDER, amount=0), 0, 1, None, None,
     'allow', ['NO_RULE_MATCH'], []),
    ({}, call('erc20', 'increaseAllowance', spender=SPENDER, increment=1), 0, 1, U256, None,
     'block', ['UNLIMITED_ALLOWANCE_UNKNOWN'], []),
    ({}, call('erc20', 'increaseAllowance', spender=SPENDER, increment=1), 0, 1, None, None,
     None, [], ['ALLOWANCE_UNAVAILABLE']),
    ({'allowance_caps': {}}, call('erc20', 'approve', spender=SPENDER, amount=101), 0, 1, None, None,
     None, [], ['ALLOWANCE_LIMIT_UNAVAILABLE']),
    ({'v6': {'prefix': 4, 'suffix': 4, 'references': {SENDER: {'recent': [REFERENCE], 'address_book': []}}}},
     NATIVE, 0, 1, None, None, 'warn', ['LOOKALIKE_RECIPIENT'], []),
    ({'v6': {'prefix': 4, 'suffix': 4, 'references': {SENDER: {'recent': [REFERENCE], 'address_book': [RECIPIENT]}}}},
     NATIVE, 0, 1, None, None, 'allow', ['NO_RULE_MATCH'], []),
    ({'v6': {'prefix': 4, 'suffix': 4, 'references': {SENDER: {'recent': [ONE_END], 'address_book': []}}}},
     NATIVE, 0, 1, None, None, 'allow', ['NO_RULE_MATCH'], []),
    ({'v6': {'prefix': 4, 'suffix': 4, 'references': {}}},
     NATIVE, 0, 1, None, None, None, [], ['LOOKALIKE_REFERENCES_UNAVAILABLE']),
    ({}, NATIVE, 11, 1, None, None, 'block', ['NATIVE_VALUE_LIMIT'], []),
    ({}, call('erc1155', 'safeTransferFrom', recipient=RECIPIENT, amount=21, token_id=2), 0, 1, None, None,
     'block', ['TOKEN_VALUE_LIMIT'], []),
    ({}, call('erc20', 'transfer', recipient=RECIPIENT, amount=20), 0, 1, None, None,
     'allow', ['NO_RULE_MATCH'], []),
    ({'token_limits': {}}, call('erc20', 'transfer', recipient=RECIPIENT, amount=21), 0, 1, None, None,
     None, [], ['TOKEN_LIMIT_UNAVAILABLE']),
    ({}, call('erc721', 'transferFrom', recipient=RECIPIENT, token_id=U256), 0, 1, None, None,
     'allow', ['NO_RULE_MATCH'], []),
    ({}, NATIVE, 0, 5, None, None, 'block', ['SOURCE_RATE_LIMIT'], []),
    ({}, NATIVE, 0, None, None, None, None, [], ['RATE_UNAVAILABLE']),
    ({'simulation': 'optional'}, NATIVE, 0, 1, None, 'reverted', 'warn', ['SIMULATION_REVERT'], []),
    ({'simulation': 'required'}, NATIVE, 0, 1, None, 'false', 'warn', ['SIMULATION_NEGATIVE_RESULT'], []),
    ({'simulation': 'optional'}, NATIVE, 0, 1, None, 'unavailable', 'warn', ['SIMULATION_INCONCLUSIVE'], []),
    ({'simulation': 'required'}, NATIVE, 0, 1, None, 'unavailable', None, [], ['SIMULATION_REQUIRED']),
    ({'simulation': 'required'}, NATIVE, 0, 1, None, 'success', 'allow', ['NO_RULE_MATCH'], []),
    ({'deny': {'target': [TARGET]}}, None, 0, 1, None, None, 'block', ['DENYLIST_MATCH'],
     ['INTERACTION_UNAVAILABLE']),
])
def test_verdict_oracle(changes, typed, value, count, allowance, sim, expected, reasons, faults):
    decision = evaluate(RulePolicy.load(policy_config(**changes)), replace(TX, value=value), typed, rate_count=count,
                        allowance=allowance, simulation=Simulation(sim, GENESIS) if sim else None)
    assert decision.recommendation == expected
    assert [hit.reason for hit in decision.matches] == reasons
    assert list(decision.faults) == faults


@pytest.mark.parametrize('amount', [0, 1, 100, 101, U256 - 1, U256])
@pytest.mark.parametrize('operation', ['approve', 'increaseAllowance', 'setApprovalForAll'])
def test_fw03_allowlisted_spender_preserves_independent_conditions(amount, operation):
    policy = RulePolicy.load(policy_config(allow={'spender': [SPENDER]}))
    typed = (call('erc721', operation, operator=SPENDER, approved=True) if operation == 'setApprovalForAll'
             else call('erc20', operation, spender=SPENDER, amount=amount))
    decision = evaluate(policy, TX, typed, allowance=amount, rate_count=1)
    assert [(hit.rule, hit.verdict) for hit in decision.matches] == [('FW00', 'allow')]
    denied = RulePolicy.load(policy_config(allow={'spender': [SPENDER]}, deny={'spender': [SPENDER]}))
    decision = evaluate(denied, replace(TX, value=11), typed, allowance=amount, rate_count=5,
                        faults=('SENDER_OUTSIDE_ENROLLMENT',))
    assert [(hit.rule, hit.reason) for hit in decision.matches] == [
        ('FW01', 'DENYLIST_MATCH'), ('FW06', 'NATIVE_VALUE_LIMIT'), ('FW07', 'SOURCE_RATE_LIMIT')]
    assert decision.faults == ('SENDER_OUTSIDE_ENROLLMENT',)


def test_conflicting_rules_have_stable_order_and_primary_reason():
    policy = RulePolicy.load(policy_config(deny={'target': [TARGET], 'recipient': [RECIPIENT]},
                                           strict=['target', 'recipient'], simulation='optional'))
    tx = replace(TX, value=11)
    result = evaluate(policy, tx, NATIVE, rate_count=5, simulation=Simulation('reverted', GENESIS))
    assert result == evaluate(policy, tx, NATIVE, rate_count=5, simulation=Simulation('reverted', GENESIS))
    assert result.primary_reason == 'DENYLIST_MATCH' and result.recommendation == 'block'
    assert [(hit.reason, hit.role) for hit in result.matches] == [
        ('DENYLIST_MATCH', 'recipient'), ('DENYLIST_MATCH', 'target'), ('TARGET_NOT_ALLOWLISTED', 'target'),
        ('RECIPIENT_NOT_ALLOWLISTED', 'recipient'), ('NATIVE_VALUE_LIMIT', 'target'),
        ('SOURCE_RATE_LIMIT', 'sender'), ('SIMULATION_REVERT', '')]
    undecided = evaluate(None, tx, NATIVE, faults=('STALE_STATE',))
    assert undecided.recommendation is None and undecided.faults == ('POLICY_UNAVAILABLE', 'STALE_STATE')


def test_concurrent_journal_and_rate_restart(tmp_path):
    now = WINDOW_NS * 2
    path = tmp_path / 'journal.db'
    journal = DecisionJournal(path, ENROLL, ENROLL.principal, clock=lambda: now, elapsed_clock=lambda: now)
    policy = RulePolicy.load(policy_config())
    journal.initialize()
    ready = threading.Barrier(8, timeout=4)

    def write(index):
        ready.wait()
        return journal.append({'correlation': f'attempt-{index}'}, policy, TX, NATIVE, source=SOURCE)

    with ThreadPoolExecutor(max_workers=8) as pool:
        records = sorted(pool.map(write, range(8)), key=lambda item: item['position'])
    assert [record['rate_count'] for record in records] == list(range(1, 9))
    assert [record['recommendation'] for record in records] == ['allow'] * 4 + ['block'] * 4
    assert all(record['enforcement_outcome'] == 'observed_only' for record in records)
    restarted = DecisionJournal(path, ENROLL, ENROLL.principal, clock=lambda: now, elapsed_clock=lambda: now)
    restarted.initialize()
    assert restarted.verify()[0] == 8
    assert restarted.append({'correlation': 'retransmission'}, policy, TX, NATIVE, source=SOURCE)['rate_count'] == 9
    other = replace(SOURCE, sender=SPENDER)
    assert restarted.append({'correlation': 'other-sender'}, policy, TX, NATIVE, source=other)['rate_count'] == 1
    now -= 1
    drift = restarted.append({'correlation': 'clock-rollback'}, policy, TX, NATIVE, source=SOURCE)
    assert drift['rate_count'] is None and 'RATE_CLOCK_UNSAFE' in drift['faults']
    now += WINDOW_NS
    assert restarted.append({'correlation': 'last-nanosecond'}, policy, TX, NATIVE, source=SOURCE)['rate_count'] == 10
    now += 1
    assert restarted.append({'correlation': 'boundary'}, policy, TX, NATIVE, source=SOURCE)['rate_count'] == 2
    assert restarted.verify()[0] == 13


def test_forward_wall_clock_jump_does_not_clear_rate_window(tmp_path):
    now = WINDOW_NS * 2
    journal = DecisionJournal(tmp_path / 'journal.db', ENROLL, ENROLL.principal, clock=lambda: now,
                              elapsed_clock=lambda: 0)
    policy = RulePolicy.load(policy_config())
    journal.initialize()
    assert journal.append({'correlation': 'one'}, policy, TX, NATIVE, source=SOURCE)['rate_count'] == 1
    now += WINDOW_NS
    changed = journal.append({'correlation': 'two'}, policy, TX, NATIVE, source=SOURCE)
    assert changed['rate_count'] is None and 'RATE_CLOCK_UNSAFE' in changed['faults']
    now -= WINDOW_NS
    assert journal.append({'correlation': 'three'}, policy, TX, NATIVE, source=SOURCE)['rate_count'] == 2


def test_atomic_rollback_local_verification_and_schema(tmp_path):
    journal = DecisionJournal(tmp_path / 'journal.db', ENROLL, ENROLL.principal)
    policy = RulePolicy.load(policy_config())
    journal.initialize()
    journal.rollback_empty()
    journal.initialize()
    first = journal.append({'correlation': 'one'}, policy, TX, NATIVE, source=SOURCE)
    with pytest.raises(sqlite3.IntegrityError):
        journal.append({'correlation': 'one'}, policy, TX, NATIVE, source=SOURCE)
    second = journal.append({'correlation': 'two'}, policy, TX, NATIVE, source=SOURCE)
    assert second['previous'] == first['digest'] and second['rate_count'] == 2
    assert second['anchor_status'] == 'unanchored' and journal.verify() == (2, second['digest'])
    with pytest.raises(JournalUnavailable, match='nonempty'):
        journal.rollback_empty()
    with pytest.raises(JournalUnavailable, match='scope'):
        DecisionJournal(journal.path, replace(ENROLL, deployment='other'), ENROLL.principal).initialize()
    with closing(sqlite3.connect(journal.path)) as db, db:
        db.execute('UPDATE v9_decisions SET digest = ? WHERE position = 1', ('invalid',))
    with pytest.raises(JournalUnavailable, match='verification'):
        journal.verify()


class Calls:
    def __init__(self, reply):
        self.reply = reply
        self.requests = []

    async def exchange(self, request, deadline):
        self.requests.append(request)
        return self.reply


@pytest.mark.parametrize(('reply', 'status'), [
    ({'result': '0x' + '00' * 32}, 'false'),
    ({'result': '0x' + '00' * 31 + '01'}, 'success'),
    ({'result': '0x'}, 'unavailable'),
    ({'result': '0x' + '00' * 31 + '02'}, 'unavailable'),
    ({'error': {'code': 3, 'message': 'execution reverted: fixture'}}, 'reverted'),
    ({'error': {'code': -32603, 'message': 'VM Exception while processing transaction: reverted'}}, 'reverted'),
    ({'error': {'code': -32603, 'message': 'unrelated error'}}, 'unavailable'),
])
def test_pinned_simulation_results(reply, status):
    upstream = Calls(reply)
    outcome = asyncio.run(simulate(upstream, replace(TX, value=2, calldata=b'\xab'),
                                   call('erc20', 'transfer', recipient=RECIPIENT, amount=1),
                                   '0x6', monotonic() + 1))
    assert outcome.status == status and outcome.block_hash == GENESIS
    assert outcome.fidelity == 'top_level_at_sampled_state' and outcome.timeout_ms == 250
    assert upstream.requests[0]['params'] == [{'from': SENDER, 'to': TARGET, 'value': '0x2', 'data': '0xab'}, '0x6']


def test_simulation_bound_and_post_increase():
    async def run():
        class Stalled:
            async def exchange(self, request, deadline):
                await asyncio.Event().wait()

        timed = await asyncio.wait_for(simulate(Stalled(), TX, NATIVE, '0x0', monotonic() + 2), .8)
        assert timed.status == 'unavailable'
        assert (await simulate(Stalled(), TX, None, '0x0', monotonic() + 2)).reason == 'INTERACTION_UNAVAILABLE'
        approval = call('erc20', 'increaseAllowance', spender=SPENDER, increment=1)
        for current, expected in [(100, 101), (U256 - 1, U256), (U256, None)]:
            upstream = Calls({'result': '0x' + current.to_bytes(32, 'big').hex()})
            assert await post_increase(upstream, TX, approval, '0x6', monotonic() + 2) == expected
            assert upstream.requests[0]['params'][0]['data'].startswith('0xdd62ed3e')
        assert await post_increase(Calls({'error': {}}), TX, approval, '0x6', monotonic() + 1) is None
    asyncio.run(run())


@pytest.mark.parametrize('journal_fault', [False, True])
def test_monitor_independent_of_simulation_and_journal(tmp_path, journal_fault):
    async def run():
        observing = asyncio.Event()
        release = asyncio.Event()
        sends = []

        async def upstream(request):
            if request['method'] == 'eth_call':
                observing.set()
                await release.wait()
                return answer(request, '0x')
            if request['method'] == 'eth_getBlockByNumber':
                return answer(request, {'hash': GENESIS, 'number': '0x0'})
            if request['method'] == 'eth_getCode':
                return answer(request, '0x')
            sends.append(request)
            return answer(request, 'sent')

        async with fixture(upstream, queue_size=1) as (app, client):
            app.policy = RulePolicy.load(policy_config(deny={'target': [TARGET]}, simulation='required'))
            app.journal = DecisionJournal(tmp_path / 'monitor.db', app.enrollment, app.enrollment.principal)
            app.journal.initialize()
            app.journal_ready = True
            writer = sqlite3.connect(app.journal.path)
            try:
                if journal_fault:
                    writer.execute('BEGIN IMMEDIATE')
                request = rpc('eth_sendTransaction', [{'from': SENDER, 'to': TARGET}])
                assert (await asyncio.wait_for(client.post('/', json=request), .2)).json()['result'] == 'sent'
                await asyncio.wait_for(observing.wait(), .2)
                for _ in range(2):
                    assert (await asyncio.wait_for(client.post('/', json=request), .2)).json()['result'] == 'sent'
                assert sends == [request] * 3 and app.metrics['gaps'] == 1
                release.set()
                await asyncio.wait_for(app.queue.join(), 2)
            finally:
                writer.close()
            health = (await client.get('/health')).json()
            assert health['prior_process_gaps'] == 'unknown'
            assert health['counts']['gaps'] == (3 if journal_fault else 1)
            entries = [item for item in health['recent'] if item['status'] == 'decoded']
            assert all(item['recommendation'] == 'block' and item['enforcement_outcome'] == 'observed_only'
                       for item in entries)
            if journal_fault:
                assert all(item['durability'] == 'provisional' and 'JOURNAL_UNAVAILABLE' in item['faults']
                           for item in entries)
                assert app.journal.verify() == (0, None)
            else:
                assert all(item['durability'] == 'durable_local' and item['anchor_status'] == 'unanchored'
                           for item in entries)
                assert app.journal.verify()[0] == 2
    asyncio.run(run())


def test_real_loopback_simulation_and_state_recheck(local_node, tmp_path):  # noqa: F811
    node, _ = local_node
    sender, recipient = map(str.lower, node.eth.accounts[:2])
    genesis = node.eth.get_block(0)['hash'].to_0x_hex()
    enrollment = replace(ENROLL, genesis=genesis, managed=frozenset(map(str.lower, node.eth.accounts)),
                         senders=frozenset({sender}))
    settings = policy_config(simulation='required',
                             v6={'prefix': 4, 'suffix': 4, 'references': {sender: {'recent': [], 'address_book': []}}})

    async def run():
        upstream = LocalUpstream(node.provider.endpoint_uri)
        journal = DecisionJournal(tmp_path / 'local.sqlite3', enrollment, enrollment.principal)
        app = MonitorProxy(upstream, enrollment, AbiRegistry('fixture', {}), b'127.0.0.1:18546',
                           policy=RulePolicy.load(settings), journal=journal)
        await app.start()
        try:
            transport = httpx.ASGITransport(app, client=('127.0.0.1', 10000))
            async with httpx.AsyncClient(transport=transport, base_url=PROXY, headers=HEADERS) as client:
                response = await client.post('/', json=rpc('eth_sendTransaction', [{'from': sender, 'to': recipient}]))
                assert response.json()['result'].startswith('0x')
                await asyncio.wait_for(app.queue.join(), 2)
                report = (await client.get('/health')).json()
                assert report['recent'][0]['recommendation'] == 'allow'
            with closing(sqlite3.connect(journal.path)) as ledger:
                record = json.loads(ledger.execute('SELECT payload FROM v9_decisions').fetchone()[0])
            assert record['simulation']['status'] == 'success' and record['anchor_status'] == 'unanchored'
            assert record['block_hash'] == record['simulation']['block_hash']
            assert record['matches'][0]['reason'] == 'NO_RULE_MATCH'
        finally:
            app.worker.cancel()
            await asyncio.gather(app.worker, return_exceptions=True)
            await upstream.session.aclose()
    asyncio.run(run())


def test_default_off_remains_inert_and_enforce_unavailable():
    assert main([], {}) == 0
    with pytest.raises(SystemExit, match='2'):
        main(['--enrollment', 'never-read'], {'V2_TX_FIREWALL': 'enforce'})


def test_reorganized_sample_discards_simulation_and_preserves_independent_match(tmp_path):
    async def run():
        calls = []

        async def upstream(request):
            method = request['method']
            calls.append(method)
            if method == 'eth_sendTransaction':
                return answer(request, 'sent')
            if method in ('eth_getCode', 'eth_call'):
                return answer(request, '0x')
            block = GENESIS if request['params'][0] == 'latest' else '0x' + '00' * 32
            return answer(request, {'hash': block, 'number': '0x1'})

        async with fixture(upstream) as (app, client):
            app.policy = RulePolicy.load(policy_config(deny={'target': [TARGET]}, simulation='required'))
            app.journal = DecisionJournal(tmp_path / 'stale.sqlite3', app.enrollment, app.enrollment.principal)
            app.journal.initialize()
            app.journal_ready = True
            response = await client.post('/', json=rpc('eth_sendTransaction', [{'from': SENDER, 'to': TARGET}]))
            assert response.json()['result'] == 'sent'
            await asyncio.wait_for(app.queue.join(), 2)
            assert calls == ['eth_sendTransaction', 'eth_getBlockByNumber', 'eth_getCode',
                             'eth_call', 'eth_getBlockByNumber']
            with closing(sqlite3.connect(app.journal.path)) as ledger:
                record = json.loads(ledger.execute('SELECT payload FROM v9_decisions').fetchone()[0])
            assert record['recommendation'] == 'block' and record['primary_reason'] == 'DENYLIST_MATCH'
            assert {'STALE_STATE', 'SIMULATION_REQUIRED'} <= set(record['faults'])
            assert record['simulation']['status'] == 'unavailable' and record['simulation']['block_hash'] is None
            assert record['enforcement_outcome'] == 'observed_only'
    asyncio.run(run())
