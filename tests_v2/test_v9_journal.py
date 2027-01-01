"""Deterministic worker and migration fixtures with an independent chain view."""

import sqlite3
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace

import pytest
from hexbytes import HexBytes
from requests import ConnectionError as RPCUnavailable

from cf_v2.tx_firewall.anchor import AnchorWorker, ChainConflict, PolicyTransport, local_web3
from cf_v2.tx_firewall.journal import DecisionJournal, JournalUnavailable
from cf_v2.tx_firewall.migration import migrate, rollback_empty
from cf_v2.tx_firewall.rules import RulePolicy
from tests_v2.test_v9_rules import ENROLL, NATIVE, SOURCE, TX, policy_config


class Chain:
    def __init__(self, journal):
        self.binding = {key: journal.scope[key] for key in ('deployment', 'chain_id', 'genesis')}
        self.binding |= {'algorithm': 1, 'ledger': 'fixture-address'}
        self.eth = self
        self.height = 1
        self.remote = None
        self.sent = []
        self.inclusion = None
        self.down = False
        self.lose_reply = False
        self.nonces = (4, 4)
        self.branch = '01'

    def get_block(self, height):
        return {'number': height, 'hash': HexBytes('0x' + self.branch * 32)}

    def sample(self):
        if self.down:
            raise RPCUnavailable()
        return (self.get_block(self.height), self.remote.position if self.remote else 0,
                self.remote.evidence if self.remote else None)

    def nonce(self):
        return self.nonces

    def fee(self):
        return 100

    def prepare(self, item, nonce, fee):
        return f'fixture-{item.position}', f'{item.position}:{nonce}:{fee}'.encode()

    def known(self, identity):
        return identity in self.sent and self.inclusion is not None

    def publish(self, item, row, head):
        self.sent.append(row['tx'])
        self.remote = item
        self.inclusion = self.height, self.get_block(self.height)['hash'].to_0x_hex()
        if self.lose_reply:
            raise RPCUnavailable()

    def receipt(self, item, tx, head):
        return self.inclusion if tx == f'fixture-{item.position}' else None


@pytest.fixture
def worker(tmp_path):
    now = [2_000_000_000]
    journal = DecisionJournal(tmp_path / 'decisions.sqlite3', ENROLL, ENROLL.principal,
                              clock=lambda: now[0], elapsed_clock=lambda: now[0])
    journal.initialize()
    chain = Chain(journal)
    return SimpleNamespace(now=now, journal=journal, chain=chain, worker=AnchorWorker(journal, chain))


def record(fixture, identity='sample', *, critical=False):
    settings = policy_config(deny={'target': [TX.target]} if critical else {}, rate_limit=1000)
    scope = fixture.journal.scope
    source = replace(SOURCE, deployment=scope['deployment'], chain_id=scope['chain_id'],
                     genesis=scope['genesis'], principal=scope['principal'])
    return fixture.journal.append({'correlation': identity}, RulePolicy.load(settings), TX, NATIVE, source=source)


def audit(fixture):
    with closing(fixture.journal._connect()) as db:
        return db.execute('SELECT state,reason FROM v9_anchor_audit ORDER BY sequence').fetchall()


def test_dispatch_upgrade_holds_legacy_unknown_and_preserves_terminal_result(tmp_path):
    journal = DecisionJournal(tmp_path / 'legacy.sqlite', ENROLL, ENROLL.principal, mode='enforce')
    journal.initialize()
    decision = {'schema': 1, 'scope': journal.scope, 'mode': 'enforce', 'policy_version': 'old',
                'actor': TX.sender, 'target': TX.target, 'method': 'eth_sendTransaction', 'authorization_generation': 1}
    with journal._write() as db:
        db.execute('DROP TABLE v9_pending_dispatch')
        journal._dispatch_record(db, decision, 'unknown', 'dispatch_intent', 'eligible', None, None)
        journal._dispatch_record(db, decision, 'unknown', 'dispatch_result', 'submission_unknown', None, None)
        journal._dispatch_record(db, decision, 'finished', 'dispatch_intent', 'eligible', None, None)
        journal._dispatch_record(db, decision, 'finished', 'dispatch_result', 'forwarded', None, None)
    journal.initialize()
    assert journal.pending_dispatch('unknown')['witness'] is None
    assert journal.pending_dispatch('finished') is None
    assert journal.verify()[0] == 4


def test_empty_enforce_journal_can_roll_back_and_reopen(tmp_path):
    journal = DecisionJournal(tmp_path / 'empty.sqlite', ENROLL, ENROLL.principal, mode='enforce')
    journal.initialize()
    journal.rollback_empty()
    with closing(journal._connect()) as db:
        assert db.execute("SELECT name FROM sqlite_master WHERE name IN ('v9_timed_blocks',"
                          "'v9_pending_dispatch')").fetchall() == []
    journal.initialize()
    assert journal.verify() == (0, None)


@pytest.mark.parametrize(('count','delta','urgent','expected'), [
    (1, 0, False, 'pending'), (1, 999_999_999, False, 'pending'), (1, 1_000_000_000, False, 'prepared'),
    (31, 0, False, 'pending'), (32, 0, False, 'prepared'), (1, 0, True, 'prepared'),
    (2, 0, True, 'prepared'), (31, 0, True, 'prepared'),
])
def test_v3_due_boundary(worker, count, delta, urgent, expected):
    for index in range(count):
        record(worker, str(index), critical=urgent and index == count - 1)
    worker.now[0] += delta
    assert worker.worker.step() == expected
    assert worker.chain.sent == []
    if expected == 'prepared':
        with closing(worker.journal._connect()) as db:
            assert db.execute("SELECT position FROM v9_anchor_outbox WHERE state='prepared'").fetchall() == [(1,)]


@pytest.mark.parametrize('lose_ack', [False, True])
def test_durable_send_and_restart(worker, lose_ack):
    local = record(worker, critical=True)
    assert local['anchor_status'] == 'unanchored'
    assert worker.worker.step() == 'prepared'
    restarted = AnchorWorker(worker.journal, worker.chain)
    worker.chain.lose_reply = lose_ack
    assert restarted.step() == ('degraded' if lose_ack else 'submitted')
    assert restarted.step() == 'included'
    worker.chain.height += 2
    assert restarted.step() == 'finalized'
    assert restarted.step() == 'idle'
    assert worker.chain.sent == ['fixture-1']
    assert restarted.health()['states'] == {'finalized': 1}
    assert [row[0] for row in audit(worker)] == (
        ['prepared', 'submission_unknown'] + ([] if lose_ack else ['submitted']) + ['included', 'finalized'])


@pytest.mark.parametrize('finalized', [False, True])
def test_fork_corrects_provisional_or_holds_finalized(worker, finalized):
    record(worker, critical=True)
    assert worker.worker.step() == 'prepared'
    assert worker.worker.step() == 'submitted'
    worker.chain.height += 2 if finalized else 0
    assert worker.worker.step() == ('finalized' if finalized else 'included')
    worker.chain.remote = None
    worker.chain.inclusion = None
    worker.chain.branch = '02'
    if finalized:
        assert worker.worker.step() == 'hold'
        assert worker.worker.health()['hold'] == 'FINALIZED_ANCHOR_REORGANIZED'
        assert worker.chain.sent == ['fixture-1']
    else:
        assert worker.worker.step() == 'reorganization_correction'
        assert worker.worker.step() == 'submitted'
        assert ('reorganization_correction', 'ANCHOR_ORPHANED') in audit(worker)
        assert worker.chain.sent == ['fixture-1', 'fixture-1']


@pytest.mark.parametrize('failure', ['nonce', 'conflict', 'receipt', 'rpc', 'lease'])
def test_failure_gates_no_additional_send(worker, failure):
    record(worker, critical=True)
    if failure == 'nonce':
        worker.chain.nonces = (4, 5)
    if failure == 'conflict':
        worker.chain.remote = SimpleNamespace(position=4, evidence=None)
    if failure == 'receipt':
        assert worker.worker.step() == 'prepared'
        assert worker.worker.step() == 'submitted'
        worker.chain.inclusion = None
        assert worker.worker.step() == 'hold'
        assert worker.chain.sent == ['fixture-1']
        return
    if failure == 'rpc':
        worker.chain.down = True
        assert worker.worker.step() == 'degraded'
    elif failure == 'lease':
        with worker.worker._lease():
            assert worker.worker.step() == 'unavailable'
        assert worker.worker.step() == 'prepared'
    else:
        assert worker.worker.step() == 'hold'
        assert worker.worker.step() == 'hold'
    assert worker.chain.sent == []


@pytest.mark.parametrize('verb', ['UPDATE', 'DELETE'])
@pytest.mark.parametrize('table', ['v9_decisions', 'v9_anchor_audit'])
def test_append_only_guards(worker, verb, table):
    record(worker, critical=True)
    worker.worker.step()
    command = f'UPDATE {table} SET position=position' if verb == 'UPDATE' else f'DELETE FROM {table}'
    with closing(worker.journal._connect()) as db, pytest.raises(sqlite3.IntegrityError, match='append-only'):
        db.execute(command)


def test_migration_backfill_scope_and_restore(worker, tmp_path):
    rollback_empty(worker.journal)
    prior = record(worker, critical=True)
    migrate(worker.journal, worker.chain.binding)
    migrate(worker.journal, worker.chain.binding)
    assert worker.journal.verify() == (1, prior['digest'])
    assert worker.worker.health()['states'] == {'pending': 1}
    with pytest.raises(JournalUnavailable, match='enrollment mismatch'):
        migrate(worker.journal, worker.chain.binding | {'ledger': 'other'})
    with pytest.raises(JournalUnavailable, match='Preserve'):
        rollback_empty(worker.journal)
    mirror = DecisionJournal(tmp_path / 'restored.db', ENROLL, ENROLL.principal)
    with closing(worker.journal._connect()) as source, closing(sqlite3.connect(mirror.path)) as target:
        source.backup(target)
    restored = AnchorWorker(mirror, worker.chain, restored=True)
    assert restored.step() == 'hold'
    assert restored.health()['hold'] == 'RESTORED_HOLD'
    with pytest.raises(JournalUnavailable, match='checkpoint'):
        restored.release_restored(1, None)
    restored.release_restored(0, None)
    assert restored.step() == 'prepared'


def test_atomic_anchor_staging_rolls_back_on_failed_admission(worker):
    record(worker)
    with pytest.raises(sqlite3.IntegrityError):
        record(worker)
    assert worker.journal.verify()[0] == 1
    assert worker.worker.health()['states'] == {'pending': 1}


def test_anchor_health_age_with_pending_record(worker):
    record(worker)
    worker.now[0] += 60_000_000_000
    assert worker.worker.health()['enforce_backlog_hold']
    assert worker.worker.health()['oldest_pending_ns'] == 60_000_000_000


def test_enforce_backlog_hold_drains_and_requires_canonical_release(worker):
    record(worker)
    worker.now[0] += 60_000_000_000
    assert worker.worker.submission_held()
    with pytest.raises(JournalUnavailable, match='needs reconciliation'):
        worker.worker.release_backlog(0, None)
    assert worker.worker.step() == 'prepared'
    assert worker.worker.step() == 'submitted'
    assert worker.worker.step() == 'included'
    worker.chain.height += 2
    assert worker.worker.step() == 'finalized'
    assert worker.worker.submission_held()
    with pytest.raises(JournalUnavailable, match='does not match'):
        worker.worker.release_backlog(0, None)
    worker.worker.release_backlog(1, worker.chain.remote.evidence)
    assert not worker.worker.submission_held()


def test_submission_hold_counts_pending_only_in_one_read(worker, monkeypatch):
    from cf_v2.tx_firewall import migration

    monkeypatch.setattr(migration, 'BACKLOG_COUNT_LIMIT', 2)
    record(worker, 'first')
    connect = worker.journal._connect
    opened = []

    def counted(*args, **kwargs):
        opened.append(True)
        return connect(*args, **kwargs)

    monkeypatch.setattr(worker.journal, '_connect', counted)
    assert not worker.worker.submission_held()
    assert len(opened) == 1
    record(worker, 'second')
    assert worker.worker.submission_held()
    with worker.journal._write() as db:
        db.execute("UPDATE v9_anchor_outbox SET state='finalized' WHERE position=1")
    assert not worker.worker.health()['enforce_backlog_hold']
    assert worker.worker.submission_held()


@pytest.mark.parametrize('endpoint', [
    'http://localhost:8545', 'http://192.0.2.1:8545', 'http://127.0.0.1:8545/?x=1',
    'https://127.0.0.1:8545', 'http://127.0.0.1:8545/path',
])
def test_worker_provider_is_local_only(endpoint):
    with pytest.raises(ValueError, match='loopback'):
        local_web3(endpoint)


@pytest.mark.parametrize(('response', 'expected'), [
    (b'[{"jsonrpc":"2.0","id":1,"result":"second"},{"jsonrpc":"2.0","id":0,"result":"first"}]',
     ['first', 'second']),
    (b'[{"jsonrpc":"2.0","id":0,"result":"first"}]', None),
    (b'[{"jsonrpc":"2.0","id":0,"result":"first"},{"jsonrpc":"2.0","id":0,"result":"second"}]', None),
    (b'[{"jsonrpc":"2.0","id":0,"result":"first"},{"jsonrpc":"2.0","id":1,"error":{}}]', None),
    (b'[{"jsonrpc":"2.0","id":0,"result":"first"},{"jsonrpc":"2.0","id":true,"result":"second"}]', None),
])
def test_policy_read_batch_requires_unique_correlated_results(response, expected):
    from unittest.mock import MagicMock
    from requests import RequestException

    worker = PolicyTransport.__new__(PolicyTransport)
    worker._endpoint = 'http://127.0.0.1:8545'
    worker._session = MagicMock()
    reply = worker._session.post.return_value.__enter__.return_value
    reply.status_code = 200
    reply.headers = {}
    reply.iter_content.return_value = iter([response])
    reads = (('eth_chainId', []), ('eth_getBlockByNumber', ['latest', False]))
    if expected is None:
        with pytest.raises(RequestException, match='Invalid policy read batch response'):
            worker._read_batch(reads)
    else:
        assert worker._read_batch(reads) == expected
    with pytest.raises(ValueError, match='Invalid read-only batch'):
        worker._read_batch((('eth_sendRawTransaction', ['0x']),))
    assert worker._session.post.call_count == 1
