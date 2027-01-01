"""Matched disposable-chain V9 latency arms for the retained experimental scope."""

import asyncio
import json
import os
import socket
from contextlib import asynccontextmanager, closing
from dataclasses import replace
from math import ceil
from pathlib import Path
from statistics import median
from time import monotonic, time
from types import SimpleNamespace

import httpx
import pytest
import uvicorn
from eth_account import Account

from cf_v2.canonical import parse_json
from cf_v2.tx_firewall.abi_registry import AbiRegistry, runtime_digest
from cf_v2.tx_firewall.anchor import AnchorWorker, PolicyTransport
from cf_v2.tx_firewall.approval import ApprovalSigner
from cf_v2.tx_firewall.enforce import EnforceProxy, OwnerGrant, enrollment_digest
from cf_v2.tx_firewall.journal import DecisionJournal
from cf_v2.tx_firewall.proxy import LocalUpstream, MonitorProxy
from cf_v2.tx_firewall.rules import RulePolicy
from integration_v2.test_local_ledger import local_node  # noqa: F401
from integration_v2.test_v9_local import live, rpc  # noqa: F401
from tests_v2.test_v9_proxy import HEADERS, rpc as request
from tests_v2.test_v9_rules import ENROLL, policy_config

ARMS = ('direct', 'monitor', 'enforce', 'simulation', 'anchoring')
INTERVAL = 0.05
DESTINATION = '0x' + '77' * 20


def distribution(samples):
    ordered = sorted(samples)
    if not ordered:
        raise AssertionError('Empty measured distribution')
    return {
        'median': median(ordered),
        'p95': ordered[ceil(.95 * len(ordered)) - 1],
        'p99': ordered[ceil(.99 * len(ordered)) - 1],
        'maximum': ordered[-1],
    }


def workload(managed, signing, count):
    for index in range(count):
        kind = index % 4
        stream = index // 4 % len(signing)
        nonce = index // (4 * len(signing))
        if kind < 2:
            yield request('eth_blockNumber', request_id=index)
        elif kind == 2:
            tx = {'from': managed[stream], 'to': DESTINATION, 'value': '0x1',
                  'gas': '0x5208', 'gasPrice': hex(10**10), 'nonce': hex(nonce)}
            yield request('eth_sendTransaction', (tx,), request_id=index)
        else:
            tx = dict(to=DESTINATION, value=1, gas=21000, gasPrice=10**10, nonce=nonce, chainId=31337)
            signed = signing[stream].sign_transaction(tx)
            yield request('eth_sendRawTransaction', (signed.raw_transaction.to_0x_hex(),), request_id=index)


@asynccontextmanager
async def listener(proxy):
    from cf_v2.tx_firewall.loopback_http import LoopbackHTTPProtocol

    with socket.socket() as bound:
        bound.bind(('127.0.0.1', 0))
        port = bound.getsockname()[1]
        bound.listen()
        proxy.authority = f'127.0.0.1:{port}'.encode()
        server = uvicorn.Server(uvicorn.Config(proxy, lifespan='off', log_level='warning', access_log=False,
                                               http=LoopbackHTTPProtocol))
        task = asyncio.create_task(server.serve(sockets=[bound]))
        try:
            async with asyncio.timeout(3):
                while not server.started:
                    if task.done():
                        task.result()
                        raise RuntimeError('Proxy listener exited')
                    await asyncio.sleep(.005)
            yield f'http://127.0.0.1:{port}'
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, 5)


async def replay(endpoint, headers, inputs, concurrency, warmups):
    clock = asyncio.get_running_loop()
    start = clock.time()
    results = []

    async with httpx.AsyncClient(timeout=5, trust_env=False, headers=headers) as client:
        async def invoke(payload):
            before = monotonic()
            try:
                response = await client.post(endpoint, json=payload)
                reply = response.json()
                ok = response.status_code == 200 and reply.get('id') == payload['id'] and 'result' in reply
                result = reply.get('result') if ok else None
                return {'id': payload['id'], 'method': payload['method'], 'elapsed_ms': 1000*(monotonic()-before),
                        'ok': ok, 'result': result, 'error': reply.get('error') if not ok else None}
            except (httpx.HTTPError, ValueError, AttributeError) as error:
                return {'id': payload['id'], 'method': payload['method'], 'elapsed_ms': 1000*(monotonic()-before),
                        'ok': False, 'result': None, 'error': type(error).__name__}

        for phase in (inputs[:warmups], inputs[warmups:]):
            phase_start = clock.time() if results else start
            for index in range(0, len(phase), concurrency):
                await asyncio.sleep(max(0, phase_start + INTERVAL * index - clock.time()))
                results.extend(await asyncio.gather(*(invoke(item) for item in phase[index:index+concurrency])))
    return results


def verify_drained_decisions(proxy, journal, expected, receipt):
    count, _ = journal.verify()
    accounting = {'expected': expected, 'queued': proxy.metrics['queued'],
                  'completed': proxy.metrics['completed'], 'durable': proxy.metrics['durable'],
                  'journal_decisions': count, 'gaps': proxy.metrics['gaps']}
    with receipt.open('x', encoding='utf-8') as stream:
        json.dump(accounting, stream)
    assert (
        count == accounting['queued'] == accounting['completed'] == accounting['durable'] == expected
        and accounting['gaps'] == 0
    ), f'Durable decision accounting mismatch: {accounting}'


@pytest.mark.parametrize('durable', [223, 224])
def test_verify_drained_decisions(tmp_path, durable):
    proxy = SimpleNamespace(metrics={'queued': 224, 'completed': 224, 'durable': durable, 'gaps': 224 - durable})
    journal = SimpleNamespace(verify=lambda: (durable, None))
    receipt = tmp_path / 'decisions.json'
    if durable == 224:
        verify_drained_decisions(proxy, journal, 224, receipt)
    else:
        with pytest.raises(AssertionError, match='Durable decision accounting mismatch'):
            verify_drained_decisions(proxy, journal, 224, receipt)
    assert json.loads(receipt.read_text())['journal_decisions'] == durable


class EnforceWithoutPublishing(EnforceProxy):
    """Fixture that verifies the real ledger and keeps anchor publication off."""

    async def _worker(self):
        return

    async def start(self):
        await super().start()
        _, position, digest = await asyncio.to_thread(self.anchor.transport.sample)
        assert (position, digest) == (0, None)
        self.anchor_state = 'verified'


async def enforce_evidence(proxy, journal, node, destination, timings, expected, sender, denied):
    submitted = [row['result'] for row in timings if row['ok'] and row['method'] != 'eth_blockNumber']
    canonical = sum(node.eth.get_transaction_receipt(identity)['status'] == 1 for identity in submitted)
    nonce = node.eth.get_transaction_count(sender)
    balance = node.eth.get_balance(denied)
    async with httpx.AsyncClient(trust_env=False, headers=HEADERS, timeout=5) as client:
        result = await client.post(destination, json=request('eth_sendTransaction',
                                    ({'from': sender, 'to': denied, 'value': '0x1'},)))
    error = result.json().get('error', {})
    assert error.get('data', {}).get('reason') == 'DENYLIST_MATCH', error
    assert node.eth.get_transaction_count(sender) == nonce and node.eth.get_balance(denied) == balance

    count, _ = journal.verify()
    with closing(journal._connect()) as db:
        rows = [parse_json(payload) for payload, in db.execute('SELECT payload FROM v9_decisions')]
        pending, = db.execute('SELECT COUNT(*) FROM v9_pending_dispatch').fetchone()
    screens = {row['correlation']: row for row in rows if row['action'] == 'screen_submission'}
    eligible = {key for key, row in screens.items() if row['enforcement_outcome'] == 'eligible'}
    blocked = [row for row in screens.values() if row['enforcement_outcome'] == 'blocked']
    intents = {row['decision'] for row in rows if row['action'] == 'dispatch_intent'}
    results = {row['decision']: row['witness']['hash'] for row in rows if row['action'] == 'dispatch_result'
               and row['enforcement_outcome'] == 'forwarded'}
    assert len(blocked) == 1 and blocked[0]['target'] == denied.lower()
    assert len(eligible) == expected and eligible == intents == results.keys()
    assert set(results.values()) == set(submitted) and len(set(submitted)) == expected
    assert count == 3 * expected + 2 and pending == 0 and proxy.metrics['durable'] == expected + 1
    return {'decisions': len(eligible), 'expected_decisions': expected, 'gaps': proxy.metrics['gaps'],
            'canonical_submissions': canonical, 'expected_submissions': expected, 'blocked_oracle': len(blocked),
            'journal_records': count, 'pending_dispatch': pending, 'finalized': None}


async def enforce_arm(live, inputs, enrolled, journal_path, keep, concurrency, warmups):
    node = live.node
    endpoint = node.provider.endpoint_uri
    sender, denied = node.eth.accounts[:2]
    settings = policy_config(rate_limit=10000, native_limit=10, deny={'target': [denied.lower()]},
                             v6={'prefix': 4, 'suffix': 4, 'references': {
                                 address: {'address_book': [], 'recent': []} for address in sorted(enrolled.senders)}})
    journal = DecisionJournal(journal_path, enrolled, enrolled.principal, mode='enforce')
    writer = live.transport.signer
    transport = PolicyTransport(endpoint, writer.key, scope=journal.scope,
                                address=live.ledger.address, abi=live.ledger.abi,
                                admin=live.transport.binding['admin'], writer=writer.address,
                                runtime_sha512=runtime_digest(node.eth.get_code(live.ledger.address).to_0x_hex()),
                                algorithm=journal.provider.algorithm)
    anchor = AnchorWorker(journal, transport)
    owner = ApprovalSigner.from_seed('matched-owner', b'\x99' * 32)
    grant_path = journal_path.with_suffix('.grant')
    digest = enrollment_digest({'scope': journal.scope, 'rules': settings, 'ledger': anchor.transport.binding})
    grant_path.write_text(owner.sign({'aud': 'chainforensics-v9-disposable-enforce', 'enrollment': digest,
                                      'scope': 'screen_submission', 'generation': 1, 'expires': int(time()) + 600}))
    grant = OwnerGrant(grant_path, owner.public.export_key(format='raw').hex(), digest)
    proxy = EnforceWithoutPublishing(LocalUpstream(endpoint), enrolled, AbiRegistry('experimental-matched', {}), b'',
                                     policy=RulePolicy.load(settings), journal=journal, grant=grant, anchor=anchor)
    try:
        await proxy.start()
        async with listener(proxy) as destination:
            timings = await replay(destination, HEADERS, inputs, concurrency, warmups)
            keep(timings)
            expected = sum(item['method'] != 'eth_blockNumber' for item in inputs)
            audit = await enforce_evidence(proxy, journal, node, destination, timings, expected, sender, denied)
        assert live.ledger.functions.position().call() == 0
        return timings, audit
    finally:
        await proxy.close()


async def arm(live, mode, concurrency, warmups, inputs, enrolled, journal_path, receipt, preflight):
    node = live.node
    endpoint = node.provider.endpoint_uri

    def keep(rows):
        with receipt.open('x', encoding='utf-8') as stream:
            json.dump({'preflight': preflight, 'concurrency': concurrency, 'warmups': warmups,
                       'timed_count': len(inputs)-warmups, 'rows': rows}, stream)

    if mode == 'direct':
        rows = await replay(endpoint, {}, inputs, concurrency, warmups)
        keep(rows)
        submitted = [item for item in rows if item['method'] != 'eth_blockNumber']
        assert all(item['ok'] and node.eth.get_transaction_receipt(item['result'])['status'] == 1
                   for item in submitted)
        return rows, None

    if mode == 'enforce':
        return await enforce_arm(live, inputs, enrolled, journal_path, keep, concurrency, warmups)

    upstream = LocalUpstream(endpoint)
    journal = DecisionJournal(journal_path, enrolled, enrolled.principal)
    rules = RulePolicy.load(policy_config(rate_limit=10000, native_limit=10, simulation=(
        'optional' if mode == 'simulation' else 'off'
    ), v6={'prefix': 4, 'suffix': 4, 'references': {
        sender: {'address_book': [], 'recent': []} for sender in enrolled.senders
    }}))
    proxy = MonitorProxy(upstream, enrolled, AbiRegistry('experimental-matched', {}), b'',
                         policy=rules, journal=journal)
    anchor = None
    worker = None
    try:
        await proxy.start()
        if mode == 'anchoring':
            original = live.transport
            transport = PolicyTransport(endpoint, original.signer.key, scope=journal.scope,
                                        address=live.ledger.address, abi=live.ledger.abi,
                                        admin=original.binding['admin'], writer=original.signer.address,
                                        runtime_sha512=runtime_digest(node.eth.get_code(live.ledger.address).to_0x_hex()),
                                        algorithm=journal.provider.algorithm)
            worker = AnchorWorker(journal, transport)
            anchor = asyncio.create_task(worker.run())
        async with listener(proxy) as destination:
            timings = await replay(destination, {'Authorization': HEADERS['Authorization']},
                                   inputs, concurrency, warmups)
            keep(timings)
            if worker and not preflight:
                states = worker.health()['states']
                assert any(states.get(state, 0) for state in ('submitted', 'included', 'finalized')), states
            await asyncio.wait_for(proxy.queue.join(), 12)
        expected = sum(item['method'] != 'eth_blockNumber' for item in inputs)
        verify_drained_decisions(proxy, journal, expected, receipt.with_suffix('.decisions.json'))
        expected_submissions = [row['result'] for row in timings if row['ok'] and row['method'] != 'eth_blockNumber']
        receipt_ok = sum(node.eth.get_transaction_receipt(identity)['status'] == 1 for identity in expected_submissions)
        final = None
        if worker:
            async with asyncio.timeout(90):
                while True:
                    health = worker.health()
                    if health['hold']:
                        raise AssertionError(f'Worker hold: {health["hold"]}')
                    states = health['states']
                    if states.get('included', 0) + states.get('finalized', 0) == expected:
                        break
                    await asyncio.sleep(.05)
                for _ in range(2):
                    await asyncio.to_thread(rpc, node, 'evm_mine')
                while worker.health()['pending']:
                    if worker.health()['hold']:
                        raise AssertionError(f'Worker hold: {worker.health()["hold"]}')
                    await asyncio.sleep(.05)
                final = worker.health()['states'].get('finalized', 0)
        return timings, {
            'decisions': journal.verify()[0], 'expected_decisions': expected, 'gaps': proxy.metrics['gaps'],
            'canonical_submissions': receipt_ok, 'expected_submissions': expected,
            'finalized': final,
        }
    finally:
        if anchor is not None:
            anchor.cancel()
            await asyncio.gather(anchor, return_exceptions=True)
        if proxy.worker is not None:
            proxy.worker.cancel()
            await asyncio.gather(proxy.worker, return_exceptions=True)
        await upstream.session.aclose()


@pytest.mark.parametrize('concurrency', [1, 8])
def test_matched_experimental(live, tmp_path, concurrency):  # noqa: F811
    preflight = os.environ.get('CF_V9_MATCHED_PREFLIGHT') == '1'
    if not preflight and not os.environ.get('CF_V9_MATCHED_RECEIPTS'):
        pytest.skip('Use the registered experimental qualification entry point')
    out = tmp_path if preflight else Path(os.environ['CF_V9_MATCHED_RECEIPTS'])
    node = live.node
    managed = tuple(node.eth.accounts[1:9])
    signing = tuple(Account.from_key((1001 + index).to_bytes(32, 'big')) for index in range(8))
    for account in signing:
        rpc(node, 'hardhat_setBalance', (account.address, hex(10**20)))
    enrolled = replace(ENROLL, genesis=live.journal.scope['genesis'],
                       managed=frozenset(account.lower() for account in node.eth.accounts),
                       senders=frozenset(account.address.lower() for account in signing)
                       | frozenset(account.lower() for account in node.eth.accounts))
    warmups, timed, repetitions = (4, 8, 1) if preflight else (50, 400, 5)
    inputs = tuple(workload(managed, signing, warmups + timed))
    series = {mode: [] for mode in ARMS}
    for repeat in range(repetitions):
        order = ARMS if repeat % 2 == 0 else tuple(reversed(ARMS))
        for mode in order:
            state = rpc(node, 'evm_snapshot')
            try:
                receipt = out / f'matched-c{concurrency}-r{repeat + 1}-{mode}.json'
                rows, audit = asyncio.run(arm(live, mode, concurrency, warmups, inputs, enrolled,
                                              tmp_path / f'{mode}-{repeat}.sqlite', receipt, preflight))
                if audit:
                    with receipt.with_suffix('.audit.json').open('x', encoding='utf-8') as stream:
                        json.dump(audit, stream)
                    assert audit['decisions'] == audit['expected_decisions'] and audit['gaps'] == 0, audit
                    assert audit['canonical_submissions'] == audit['expected_submissions'], audit
                    if mode == 'anchoring':
                        assert audit['finalized'] == audit['expected_decisions'], audit
                series[mode].extend(rows[warmups:])
            finally:
                assert rpc(node, 'evm_revert', (state,)) is True
    report = {}
    for mode, rows in series.items():
        assert len(rows) == timed * repetitions
        report[mode] = {
            'raw_ms': distribution([row['elapsed_ms'] for row in rows]),
            'errors': sum(not row['ok'] for row in rows),
            'timed': len(rows),
        }
    for measured, baseline in (('monitor', 'direct'), ('enforce', 'direct'),
                               ('simulation', 'monitor'), ('anchoring', 'monitor')):
        pairs = zip(series[measured], series[baseline], strict=True)
        report[measured]['additional_ms'] = distribution([a['elapsed_ms']-b['elapsed_ms'] for a, b in pairs])
    with (out / f'matched-c{concurrency}-summary.json').open('x', encoding='utf-8') as stream:
        json.dump({'preflight': preflight, 'results': report}, stream, sort_keys=True)
    print(json.dumps({'preflight': preflight, 'results': report}, sort_keys=True))
    for result in report.values():
        assert result['errors'] / result['timed'] <= .001
    if not preflight:
        limits = {'monitor': dict(median=10, p95=25, p99=50, maximum=150),
                  'enforce': dict(median=15, p95=50, p99=100, maximum=300),
                  'simulation': dict(median=15, p95=50, p99=125, maximum=300),
                  'anchoring': dict(p95=15, p99=40)}
        for mode, gates in limits.items():
            for metric, limit in gates.items():
                assert report[mode]['additional_ms'][metric] <= limit, (mode, metric, report)

