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
CLOCK_TOLERANCE_NS = 1_000_000_000
WRITE_ADMISSION_SECONDS = 0.1
# SQLite PRAGMA assignments do not accept bound parameters. Select a statement
# from the finite, integer-only admission range rather than interpolate at execution.
_BUSY_TIMEOUT_SQL = tuple(f'PRAGMA busy_timeout={ms}' for ms in range(int(WRITE_ADMISSION_SECONDS * 1000) + 1))


class JournalUnavailable(RuntimeError):
    pass


class DecisionJournal:
    def __init__(self, path, enrollment, principal, provider=None, *, clock=time_ns, elapsed_clock=monotonic_ns):
        self.path = Path(path).resolve()
        self.scope = {
            'deployment': enrollment.deployment, 'chain_id': enrollment.chain_id,
            'genesis': enrollment.genesis, 'principal': principal, 'mode': 'monitor',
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
            db.execute('INSERT OR IGNORE INTO v9_journal_config VALUES (1, ?)', (self._scope_bytes,))
            self._check_scope(db)

    def _digest(self, payload):
        digest = self.provider.digest(payload, PayloadType.CHAIN_EVENT)
        return f'{digest.algorithm.value}:{digest.hex}'

    def _capacity(self):
        paths = [self.path, self.path.with_name(self.path.name + '-wal')]
        total = 0
        for path in paths:
            try:
                total += path.stat().st_size
            except FileNotFoundError:
                continue
        if total >= JOURNAL_BUDGET:
            raise JournalUnavailable('Journal capacity exhausted')

    def append(self, observation, policy, tx=None, call=None, *, source=None, allowance=None, simulation=None,
               faults=()):
        """Atomically commit rate accounting and the corresponding decision."""
        with self._write() as db:
            self._check_scope(db)
            self._capacity()
            position, previous, last_payload = db.execute('SELECT position, digest, payload FROM v9_decisions '
                                                          'ORDER BY position DESC LIMIT 1').fetchone() or (0, None, None)
            if last_payload is not None and self._digest(last_payload) != previous:
                raise JournalUnavailable('Journal head verification failed')
            stamp = self.clock()
            stable = abs(stamp - self.elapsed_clock() - self._offset) <= CLOCK_TOLERANCE_NS
            count = reserve(db, source, stamp) if source is not None and stable else None
            if source is not None and count is None:
                faults = (*faults, 'RATE_CLOCK_UNSAFE')
            assessment = evaluate(policy, tx, call, rate_count=count, allowance=allowance,
                                  simulation=simulation, faults=faults)
            record = {
                **observation, 'schema': 1, 'domain': 'v9.firewall.decision',
                'position': position + 1, 'previous': previous,
                'scope': self.scope, 'timestamp_ns': stamp,
                'mode': 'monitor', 'policy_version': policy.version if policy else None,
                'action': 'observe_submission', 'actor': tx.sender if tx else None, 'target': tx.target if tx else None,
                'enforcement_outcome': 'observed_only', 'rate_count': count, 'post_increase_base_units': allowance,
                'simulation': asdict(simulation) if simulation else None, 'durability': 'durable_local',
                'anchor_status': 'unanchored', 'recommendation': assessment.recommendation,
                'primary_reason': assessment.primary_reason, 'matches': [asdict(match) for match in assessment.matches],
                'faults': list(assessment.faults),
            }
            payload = canonical_bytes(record)
            digest = self._digest(payload)
            db.execute('INSERT INTO v9_decisions VALUES (?, ?, ?, ?)', (position + 1, observation['correlation'],
                                                                      digest, payload))
        return record | {'digest': digest}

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
