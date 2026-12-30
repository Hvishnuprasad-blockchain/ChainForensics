"""Additive, transactionally staged PolicyLedger outbox."""

from contextlib import closing

from cf_v2.canonical import canonical_bytes
from cf_v2.tx_firewall.journal import JournalUnavailable

CRITICAL = """(
    json_extract(CAST({payload} AS TEXT), '$.recommendation') = 'block'
    OR json_extract(CAST({payload} AS TEXT), '$.enforcement_outcome') IN ('blocked', 'held')
    OR json_extract(CAST({payload} AS TEXT), '$.action') IN ('approval_confirmed', 'approval_consumed')
) IS TRUE"""

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS v9_anchor_config (singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
    "binding BLOB NOT NULL, hold TEXT)",
    "CREATE TABLE IF NOT EXISTS v9_anchor_outbox (position INTEGER PRIMARY KEY, critical INTEGER NOT NULL, "
    "state TEXT NOT NULL DEFAULT 'pending', nonce INTEGER, fee INTEGER, tx TEXT, raw BLOB, "
    "block INTEGER, block_hash TEXT, FOREIGN KEY(position) REFERENCES v9_decisions(position))",
    "CREATE INDEX IF NOT EXISTS v9_anchor_by_state ON v9_anchor_outbox(state,position)",
    "CREATE TABLE IF NOT EXISTS v9_anchor_audit (sequence INTEGER PRIMARY KEY, "
    "position INTEGER, state TEXT NOT NULL, reason TEXT, stamp INTEGER NOT NULL)",
    "CREATE TRIGGER IF NOT EXISTS v9_anchor_stage AFTER INSERT ON v9_decisions BEGIN "
    "INSERT INTO v9_anchor_outbox(position,critical) VALUES (NEW.position,"
    + CRITICAL.format(payload="NEW.payload") + "); END",
    "CREATE TRIGGER IF NOT EXISTS v9_decision_immutable_update BEFORE UPDATE ON v9_decisions BEGIN "
    "SELECT RAISE(ABORT,'Policy decisions are append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS v9_decision_immutable_delete BEFORE DELETE ON v9_decisions BEGIN "
    "SELECT RAISE(ABORT,'Policy decisions are append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS v9_anchor_audit_no_update BEFORE UPDATE ON v9_anchor_audit BEGIN "
    "SELECT RAISE(ABORT,'Anchor audit is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS v9_anchor_audit_no_delete BEFORE DELETE ON v9_anchor_audit BEGIN "
    "SELECT RAISE(ABORT,'Anchor audit is append-only'); END",
)


def audit(db, journal, position, state, reason=None):
    db.execute("INSERT INTO v9_anchor_audit(position,state,reason,stamp) VALUES (?,?,?,?)",
               (position, state, reason, journal.clock()))


def migrate(journal, binding, *, restored=False):
    """Keep the existing journal and stage historical records without changing their bytes."""
    journal.initialize()
    journal.verify()
    expected = canonical_bytes(binding)
    with journal._write() as db:
        journal._check_scope(db)
        for statement in _SCHEMA:
            db.execute(statement)
        current = db.execute("SELECT binding FROM v9_anchor_config").fetchone()
        if current is None:
            db.execute("INSERT INTO v9_anchor_config VALUES(1,?,?)",
                       (expected, 'RESTORED_HOLD' if restored else None))
            db.execute("INSERT INTO v9_anchor_outbox(position,critical) SELECT position,"
                       + CRITICAL.format(payload="payload") + " FROM v9_decisions ORDER BY position")
        elif current[0] != expected:
            raise JournalUnavailable('PolicyLedger enrollment mismatch')
        if restored:
            db.execute("UPDATE v9_anchor_config SET hold='RESTORED_HOLD' WHERE singleton=1")
            audit(db, journal, None, 'hold', 'RESTORED_HOLD')


def rollback_empty(journal):
    """Remove only unused Slice 5 state. Keep the earlier journal and policy tables."""
    with journal._write() as db:
        if any(db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
               for table in ('v9_anchor_outbox', 'v9_anchor_audit')):
            raise JournalUnavailable('Preserve PolicyLedger recovery history')
        for trigger in ('v9_anchor_stage', 'v9_decision_immutable_update', 'v9_decision_immutable_delete',
                        'v9_anchor_audit_no_update', 'v9_anchor_audit_no_delete'):
            db.execute(f"DROP TRIGGER {trigger}")
        for table in ('v9_anchor_outbox', 'v9_anchor_audit', 'v9_anchor_config'):
            db.execute(f"DROP TABLE {table}")


def status(journal):
    with closing(journal._connect()) as db:
        db.execute("BEGIN")
        hold = db.execute("SELECT hold FROM v9_anchor_config").fetchone()[0]
        counts = dict(db.execute("SELECT state, COUNT(*) FROM v9_anchor_outbox GROUP BY state"))
        row = db.execute("SELECT d.payload FROM v9_decisions d JOIN v9_anchor_outbox o USING(position) "
                         "WHERE o.state!='finalized' ORDER BY d.position LIMIT 1").fetchone()
    from cf_v2.canonical import parse_json

    age = max(0, journal.clock() - int(parse_json(row[0])['timestamp_ns'])) if row else 0
    pending = sum(count for state, count in counts.items() if state != 'finalized')
    return {'hold': hold, 'states': counts, 'pending': pending, 'oldest_pending_ns': age,
            'enforce_backlog_hold': pending >= 4096 or age >= 60_000_000_000}
