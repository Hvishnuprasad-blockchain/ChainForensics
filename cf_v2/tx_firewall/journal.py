"""Initial local monitor decision journal. It has no on-chain finality state."""

import sqlite3
from contextlib import closing, contextmanager
from dataclasses import asdict
from pathlib import Path
from threading import Lock
from time import monotonic, monotonic_ns, time_ns

from cf_v2.canonical import canonical_bytes, parse_json
from cf_v2.hash_provider import HashProvider, PayloadType
from cf_v2.tx_firewall.rate_limit import SCHEMA, reserve
from cf_v2.tx_firewall.rules import evaluate

JOURNAL_BUDGET = 1024**3
ENFORCE_FAULT_RESERVE = 8 * 1024**2
CLOCK_TOLERANCE_NS = 1_000_000_000
WRITE_ADMISSION_SECONDS = 0.1
# SQLite PRAGMA assignments do not accept bound parameters. Select a statement
# from the finite, integer-only admission range rather than interpolate at execution.
_BUSY_TIMEOUT_SQL = tuple(f'PRAGMA busy_timeout={ms}' for ms in range(int(WRITE_ADMISSION_SECONDS * 1000) + 1))


class JournalUnavailable(RuntimeError):
    pass


class DecisionJournal:
    def __init__(self, path, enrollment, principal, provider=None, *, clock=time_ns, elapsed_clock=monotonic_ns,
                 mode='monitor'):
        if mode not in ('monitor', 'enforce'):
            raise ValueError('Invalid journal mode')
        self.path = Path(path).resolve()
        self.scope = {
            'deployment': enrollment.deployment, 'chain_id': enrollment.chain_id,
            'genesis': enrollment.genesis, 'principal': principal, 'mode': mode,
        }
        self.provider = HashProvider() if provider is None else provider
        self.clock = clock
        self.elapsed_clock = elapsed_clock
        self._offset = clock() - elapsed_clock()
        self._scope_bytes = canonical_bytes(self.scope | {'algorithm': self.provider.algorithm.value, 'schema': 1})
        self._writer = Lock()

    def _check_scope(self, db):
        row = db.execute('SELECT scope FROM v9_journal_config WHERE singleton = 1').fetchone()
        if row != (self._scope_bytes,):
            raise JournalUnavailable('Journal scope mismatch')

    def _connect(self, timeout=WRITE_ADMISSION_SECONDS):
        db = sqlite3.connect(self.path, timeout=timeout)
        try:
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA wal_autocheckpoint=64')
            return db
        except sqlite3.Error:
            db.close()
            raise

    @contextmanager
    def _write(self):
        deadline = monotonic() + WRITE_ADMISSION_SECONDS
        if not self._writer.acquire(timeout=WRITE_ADMISSION_SECONDS):
            raise JournalUnavailable('Journal write admission timed out')
        try:
            with closing(self._connect(max(0, deadline - monotonic()))) as db, db:
                remaining = int((deadline - monotonic()) * 1000)
                if not 0 <= remaining < len(_BUSY_TIMEOUT_SQL):
                    raise JournalUnavailable('Journal write admission timed out')
                db.execute(_BUSY_TIMEOUT_SQL[remaining])
                db.execute('BEGIN IMMEDIATE')
                yield db
        finally:
            self._writer.release()

    def initialize(self):
        with closing(self._connect()) as db, db:
            if db.execute('PRAGMA journal_mode=WAL').fetchone()[0] != 'wal':
                raise JournalUnavailable('WAL unavailable')
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS v9_journal_config (singleton INTEGER PRIMARY KEY '
                       'CHECK(singleton = 1), scope BLOB NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS v9_decisions (position INTEGER PRIMARY KEY, '
                       'decision_id TEXT NOT NULL UNIQUE, digest TEXT NOT NULL, payload BLOB NOT NULL)')
            for statement in SCHEMA:
                db.execute(statement)
            if self.scope['mode'] == 'enforce':
                db.execute('CREATE TABLE IF NOT EXISTS v9_timed_blocks (target TEXT NOT NULL, '
                           'event TEXT NOT NULL, stop_ns INTEGER NOT NULL, generation INTEGER NOT NULL, '
                           'PRIMARY KEY(target,event))')
                self._initialize_dispatch(db)
            db.execute('INSERT OR IGNORE INTO v9_journal_config VALUES (1, ?)', (self._scope_bytes,))
            self._check_scope(db)

    def _digest(self, payload):
        digest = self.provider.digest(payload, PayloadType.CHAIN_EVENT)
        return f'{digest.algorithm.value}:{digest.hex}'

    def _capacity(self, reserve=0):
        paths = [self.path, self.path.with_name(self.path.name + '-wal')]
        total = 0
        for path in paths:
            try:
                total += path.stat().st_size
            except FileNotFoundError:
                continue
        if total >= JOURNAL_BUDGET - reserve:
            raise JournalUnavailable('Journal capacity exhausted')

    def _head(self, db):
        position, previous, payload = db.execute('SELECT position, digest, payload FROM v9_decisions '
                                                 'ORDER BY position DESC LIMIT 1').fetchone() or (0, None, None)
        if payload is not None and self._digest(payload) != previous:
            raise JournalUnavailable('Journal head verification failed')
        return position, previous

    def _insert(self, db, record):
        payload = canonical_bytes(record)
        digest = self._digest(payload)
        db.execute('INSERT INTO v9_decisions VALUES (?, ?, ?, ?)',
                   (record['position'], record['correlation'], digest, payload))
        return record | {'digest': digest}

    def append(self, observation, policy, tx=None, call=None, *, source=None, allowance=None, simulation=None,
               faults=()):
        """Atomically commit rate accounting and the corresponding decision."""
        with self._write() as db:
            self._check_scope(db)
            self._capacity()
            position, previous = self._head(db)
            stamp = self.clock()
            stable = abs(stamp - self.elapsed_clock() - self._offset) <= CLOCK_TOLERANCE_NS
            count = reserve(db, source, stamp) if source is not None and stable else None
            if source is not None and count is None:
                faults = (*faults, 'RATE_CLOCK_UNSAFE')
            assessment = evaluate(policy, tx, call, rate_count=count, allowance=allowance,
                                  simulation=simulation, faults=faults)
            mode = self.scope['mode']
            record = {
                **observation, 'schema': 1, 'domain': 'v9.firewall.decision',
                'position': position + 1, 'previous': previous,
                'scope': self.scope, 'timestamp_ns': stamp,
                'mode': mode, 'policy_version': policy.version if policy else None,
                'action': 'observe_submission', 'actor': tx.sender if tx else None, 'target': tx.target if tx else None,
                'enforcement_outcome': 'observed_only', 'rate_count': count, 'post_increase_base_units': allowance,
                'simulation': asdict(simulation) if simulation else None, 'durability': 'durable_local',
                'anchor_status': 'unanchored', 'recommendation': assessment.recommendation,
                'primary_reason': assessment.primary_reason, 'matches': [asdict(match) for match in assessment.matches],
                'faults': list(assessment.faults),
            }
            if mode == 'enforce':
                outcome = ('blocked' if assessment.recommendation == 'block' else
                           'held' if assessment.faults else 'eligible')
                if policy is not None and tx is not None and stable and count is not None:
                    block = self._timed_block(db, tx.target, observation['authorization_generation'], stamp)
                    if block is not None:
                        outcome = 'blocked'
                        record.update(recommendation='block', primary_reason='APPROVED_TIMED_BLOCK', timed_block=block)
                if outcome == 'eligible':
                    if self._sender_pending(db, tx.sender):
                        outcome = 'held'
                        record['faults'].append('UNRESOLVED_DISPATCH')
                    try:
                        self._capacity(ENFORCE_FAULT_RESERVE)
                    except JournalUnavailable:
                        outcome = 'held'
                        record['faults'].append('JOURNAL_RESERVED')
                record.update(action='screen_submission', enforcement_outcome=outcome)
            return self._insert(db, record)

    def _timed_block(self, db, target, generation, stamp):
        rows = db.execute('SELECT event,stop_ns FROM v9_timed_blocks WHERE target=? AND generation=? AND stop_ns>? '
                          'ORDER BY stop_ns DESC,event', (target, generation, stamp))
        active = None
        for event, stop in rows:
            if active is None:
                active = db.execute('SELECT generation,fingerprint FROM v9_policy_active').fetchone()
            block = self._record(db, event)
            if (block is None or block['action'] != 'timed_block_activated'
                    or target not in block['targets'] or stop != block['stop_ns']
                    or generation != block['authorization_generation']):
                raise JournalUnavailable('Timed block evidence mismatch')
            if active == (block['policy_generation'], block['policy_fingerprint']):
                return event
        return None

    @staticmethod
    def _initialize_dispatch(db):
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='v9_pending_dispatch'").fetchone():
            return
        db.execute('CREATE TABLE v9_pending_dispatch (decision TEXT PRIMARY KEY, sender TEXT NOT NULL)')
        db.execute('CREATE INDEX v9_pending_dispatch_sender ON v9_pending_dispatch(sender)')
        # Older journals can contain an intent without a conclusive result but lack a chain witness.
        db.execute("INSERT INTO v9_pending_dispatch SELECT substr(intent.decision_id,1,length(intent.decision_id)-16), "
                   "json_extract(CAST(intent.payload AS TEXT),'$.actor') FROM v9_decisions intent "
                   "LEFT JOIN v9_decisions result ON result.decision_id=substr(intent.decision_id,1,"
                   "length(intent.decision_id)-16)||'.dispatch_result' "
                   "WHERE substr(intent.decision_id,-16)='.dispatch_intent' AND (result.decision_id IS NULL OR "
                   "json_extract(CAST(result.payload AS TEXT),'$.enforcement_outcome')='submission_unknown')")

    @staticmethod
    def _sender_pending(db, sender):
        return db.execute('SELECT 1 FROM v9_pending_dispatch WHERE sender=? LIMIT 1', (sender,)).fetchone() is not None

    def pending_dispatch(self, decision):
        with closing(self._connect()) as db:
            db.execute('BEGIN')
            self._check_scope(db)
            return self._pending_dispatch(db, decision)

    def reconciled_dispatch(self, decision):
        with closing(self._connect()) as db:
            self._check_scope(db)
            return self._record(db, f'{decision}.dispatch_reconciled')

    def _pending_dispatch(self, db, decision):
        if db.execute('SELECT 1 FROM v9_pending_dispatch WHERE decision=?', (decision,)).fetchone() is None:
            return None
        intent = self._record(db, f'{decision}.dispatch_intent')
        if intent is None or intent.get('decision') != decision:
            raise JournalUnavailable('Pending dispatch intent mismatch')
        return intent

    def _record(self, db, identity):
        row = db.execute('SELECT payload,digest FROM v9_decisions WHERE decision_id=?', (identity,)).fetchone()
        if row is None:
            return None
        payload, digest = row
        if self._digest(payload) != digest:
            raise JournalUnavailable('Decision verification failed')
        record = parse_json(payload)
        if record.get('scope') != self.scope or record.get('correlation') != identity:
            raise JournalUnavailable('Decision scope mismatch')
        return record

    def activate_enforce(self, generation, enrollment_digest):
        """Fence rollback and record the transition before enabling screened dispatch."""
        if self.scope['mode'] != 'enforce':
            raise ValueError('Enforce activation requires an enforce journal')
        with self._write() as db:
            self._check_scope(db)
            db.execute('CREATE TABLE IF NOT EXISTS v9_enforce_generation ('
                       'singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation INTEGER NOT NULL, '
                       'enrollment_digest TEXT NOT NULL)')
            active = db.execute('SELECT generation, enrollment_digest FROM v9_enforce_generation').fetchone()
            if active == (generation, enrollment_digest):
                return
            if active is not None and generation <= active[0]:
                raise JournalUnavailable('Stale enforce generation')
            self._capacity(ENFORCE_FAULT_RESERVE)
            position, previous = self._head(db)
            db.execute('INSERT OR REPLACE INTO v9_enforce_generation VALUES(1,?,?)', (generation, enrollment_digest))
            self._insert(db, {'schema': 1, 'scope': self.scope, 'mode': 'enforce', 'position': position + 1,
                              'previous': previous, 'correlation': f'enforce-generation-{generation}',
                              'domain': 'v9.firewall.authorization', 'timestamp_ns': self.clock(),
                              'action': 'activate_enforce', 'authorization_generation': generation,
                              'enrollment_digest': enrollment_digest, 'durability': 'durable_local',
                              'anchor_status': 'unanchored'})

    def dispatch_event(self, decision, action, outcome, *, reason=None, witness=None):
        """Append a redacted dispatch intent or disposition to the same durable history."""
        if self.scope['mode'] != 'enforce' or action not in ('dispatch_intent', 'dispatch_result'):
            raise ValueError('Invalid enforce dispatch event')
        with self._write() as db:
            self._check_scope(db)
            self._capacity(ENFORCE_FAULT_RESERVE if action == 'dispatch_intent' else 0)
            correlation = decision['correlation']
            if action == 'dispatch_intent':
                if self._sender_pending(db, decision['actor']):
                    raise JournalUnavailable('Sender has an unresolved dispatch')
                db.execute('INSERT INTO v9_pending_dispatch VALUES (?,?)', (correlation, decision['actor']))
            elif outcome != 'submission_unknown':
                db.execute('DELETE FROM v9_pending_dispatch WHERE decision=?', (correlation,))
            return self._dispatch_record(db, decision, correlation, action, outcome, reason, witness)

    def _dispatch_record(self, db, decision, correlation, action, outcome, reason, witness):
        position, previous = self._head(db)
        record = {key: decision[key] for key in ('schema', 'scope', 'mode', 'policy_version', 'actor',
                                                'target', 'method', 'authorization_generation')}
        return self._insert(db, record | {
                'domain': 'v9.firewall.dispatch', 'position': position + 1, 'previous': previous,
                'correlation': f'{correlation}.{action}', 'decision': correlation,
                'timestamp_ns': self.clock(), 'action': action, 'enforcement_outcome': outcome,
                'reason': reason, 'witness': witness,
                'durability': 'durable_local', 'anchor_status': 'unanchored',
        })

    def resolve_dispatch(self, decision, intent, receipt):
        with self._write() as db:
            self._check_scope(db)
            self._capacity()
            if self._pending_dispatch(db, decision) != intent:
                raise JournalUnavailable('Dispatch changed during reconciliation')
            outcome = 'confirmed' if receipt['status'] == 1 else 'reverted'
            self._dispatch_record(db, intent, decision, 'dispatch_reconciled', outcome, None, receipt)
            db.execute('DELETE FROM v9_pending_dispatch WHERE decision=?', (decision,))
        return outcome

    def verify(self):
        """Read a consistent local history. An independent head is needed to detect truncation."""
        previous = None
        count = 0
        with closing(self._connect()) as db:
            db.execute('BEGIN')
            self._check_scope(db)
            rows = db.execute('SELECT position, decision_id, digest, payload FROM v9_decisions ORDER BY position')
            for position, identity, digest, payload in rows:
                count += 1
                record = parse_json(payload)
                if (position != count or record['position'] != position or record['correlation'] != identity
                        or record['previous'] != previous or canonical_bytes(record) != payload
                        or self._digest(payload) != digest):
                    raise JournalUnavailable('Journal history verification failed')
                previous = digest
        return count, previous

    def rollback_empty(self):
        """Reverse the additive local schema only before a decision has been committed."""
        with self._write() as db:
            self._check_scope(db)
            if db.execute('SELECT 1 FROM v9_decisions LIMIT 1').fetchone():
                raise JournalUnavailable('Preserve nonempty decision history')
            db.execute('DROP TABLE v9_decisions')
            db.execute('DROP TABLE v9_journal_config')
            db.execute('DROP TABLE v9_rate_attempts')
            db.execute('DROP TABLE v9_rate_clock')
            if self.scope['mode'] == 'enforce':
                db.execute('DROP TABLE v9_timed_blocks')
                db.execute('DROP TABLE v9_pending_dispatch')
