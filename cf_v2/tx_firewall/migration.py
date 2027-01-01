"""Additive, transactionally staged PolicyLedger outbox."""

from contextlib import closing

from cf_v2.canonical import canonical_bytes
from cf_v2.tx_firewall.journal import JournalUnavailable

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
    "INSERT INTO v9_anchor_outbox(position,critical) VALUES (NEW.position, ("
    "json_extract(CAST(NEW.payload AS TEXT), '$.recommendation') = 'block' "
    "OR json_extract(CAST(NEW.payload AS TEXT), '$.enforcement_outcome') IN ('blocked', 'held') "
    "OR json_extract(CAST(NEW.payload AS TEXT), '$.action') IN ('approval_confirmed', 'approval_consumed')"
    ") IS TRUE); END",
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


def submission_held(db):
    row = db.execute("SELECT state FROM v9_anchor_audit WHERE state IN ('enforce_hold','enforce_release') "
                     'ORDER BY sequence DESC LIMIT 1').fetchone()
    return row == ('enforce_hold',)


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
            db.execute("INSERT INTO v9_anchor_outbox(position,critical) SELECT position, ("
                       "json_extract(CAST(payload AS TEXT), '$.recommendation') = 'block' "
                       "OR json_extract(CAST(payload AS TEXT), '$.enforcement_outcome') IN ('blocked', 'held') "
                       "OR json_extract(CAST(payload AS TEXT), '$.action') IN ('approval_confirmed', 'approval_consumed')"
                       ") IS TRUE FROM v9_decisions ORDER BY position")
        elif current[0] != expected:
            raise JournalUnavailable('PolicyLedger enrollment mismatch')
        if restored:
            db.execute("UPDATE v9_anchor_config SET hold='RESTORED_HOLD' WHERE singleton=1")
            audit(db, journal, None, 'hold', 'RESTORED_HOLD')


def rollback_empty(journal):
    """Remove only unused Slice 5 state. Keep the earlier journal and policy tables."""
    with journal._write() as db:
        if (db.execute("SELECT 1 FROM v9_anchor_outbox LIMIT 1").fetchone()
                or db.execute("SELECT 1 FROM v9_anchor_audit LIMIT 1").fetchone()):
            raise JournalUnavailable('Preserve PolicyLedger recovery history')
        db.execute('DROP TRIGGER v9_anchor_stage')
        db.execute('DROP TRIGGER v9_decision_immutable_update')
        db.execute('DROP TRIGGER v9_decision_immutable_delete')
        db.execute('DROP TRIGGER v9_anchor_audit_no_update')
        db.execute('DROP TRIGGER v9_anchor_audit_no_delete')
        db.execute('DROP TABLE v9_anchor_outbox')
        db.execute('DROP TABLE v9_anchor_audit')
        db.execute('DROP TABLE v9_anchor_config')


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
