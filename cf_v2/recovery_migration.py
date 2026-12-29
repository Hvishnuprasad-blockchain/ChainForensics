"""Additive confirmation schema and verified, hold-on-restore SQLite copies."""

import sqlite3
from contextlib import closing
from itertools import zip_longest
from pathlib import Path

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS v8_confirmation_config (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), binding TEXT NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('normal','drain','hold'))
    )""",
    """CREATE TABLE IF NOT EXISTS v8_confirmation_outbox (
        attempt TEXT PRIMARY KEY REFERENCES v8_recovery_candidate(attempt), evidence TEXT NOT NULL, binding TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('awaiting_witness','queued','prepared','sending','submitted','ambiguous',
                      'included','finalized','blocked','unresolved','failed')),
        due_ms INTEGER NOT NULL DEFAULT 0, fence INTEGER NOT NULL DEFAULT 0, lease_ms INTEGER NOT NULL DEFAULT 0,
        sends INTEGER NOT NULL DEFAULT 0 CHECK(sends BETWEEN 0 AND 6), first_send_ms INTEGER,
        reason TEXT, receipt TEXT, eligibility TEXT, next_send_ms INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS v8_confirmation_nonce (
        nonce INTEGER PRIMARY KEY, attempt TEXT NOT NULL UNIQUE REFERENCES v8_confirmation_outbox(attempt)
    )""",
    """CREATE TABLE IF NOT EXISTS v8_confirmation_transaction (
        attempt TEXT NOT NULL REFERENCES v8_confirmation_outbox(attempt), revision INTEGER NOT NULL CHECK(revision IN (0,1)),
        hash TEXT NOT NULL UNIQUE, nonce INTEGER NOT NULL REFERENCES v8_confirmation_nonce(nonce),
        raw BLOB NOT NULL, fee INTEGER NOT NULL, prepared_ms INTEGER NOT NULL,
        PRIMARY KEY(attempt,revision)
    )""",
    """CREATE TABLE IF NOT EXISTS v8_confirmation_observation (
        sequence INTEGER PRIMARY KEY, attempt TEXT REFERENCES v8_confirmation_outbox(attempt), stamp_ms INTEGER NOT NULL,
        reason TEXT NOT NULL, details TEXT
    )""",
    """CREATE INDEX IF NOT EXISTS v8_confirmation_due ON v8_confirmation_outbox(due_ms,attempt)""",
    """CREATE INDEX IF NOT EXISTS v8_confirmation_incident ON v8_recovery_attempt(scope,incident,t0)""",
    """CREATE TRIGGER IF NOT EXISTS v8_confirmation_immutable BEFORE UPDATE OF attempt,evidence,binding
    ON v8_confirmation_outbox BEGIN SELECT RAISE(ABORT,'immutable confirmation identity'); END""",
    """CREATE TRIGGER IF NOT EXISTS v8_confirmation_reserve AFTER INSERT ON v8_recovery_candidate BEGIN
        INSERT INTO v8_confirmation_outbox(attempt,evidence,binding,status)
        SELECT NEW.attempt, NEW.evidence, binding, 'awaiting_witness' FROM v8_confirmation_config;
    END""",
    """CREATE TRIGGER IF NOT EXISTS v8_confirmation_witness AFTER UPDATE OF durable_ms,blocked ON v8_recovery_candidate
    WHEN OLD.durable_ms IS NULL AND OLD.blocked IS NULL BEGIN
        UPDATE v8_confirmation_outbox SET status=CASE WHEN NEW.blocked IS NOT NULL THEN 'blocked' ELSE 'queued' END,
            reason=NEW.blocked WHERE attempt=NEW.attempt AND (NEW.durable_ms IS NOT NULL OR NEW.blocked IS NOT NULL);
    END""",
)


def initialize_confirmation(db):
    for statement in SCHEMA:
        db.execute(statement)


def bind_confirmation(db, binding):
    db.execute("INSERT OR IGNORE INTO v8_confirmation_config VALUES (1,?,'hold')", (binding,))
    if db.execute("SELECT binding FROM v8_confirmation_config").fetchone()[0] != binding:
        raise ValueError("Confirmation store is pinned to another chain, registry or signer")
    db.execute("""INSERT OR IGNORE INTO v8_confirmation_outbox(attempt,evidence,binding,status,reason)
                  SELECT attempt,evidence,?,CASE WHEN blocked IS NOT NULL THEN 'blocked'
                  WHEN durable_ms IS NULL THEN 'awaiting_witness' ELSE 'queued' END,blocked FROM v8_recovery_candidate""",
               (binding,))


def copy_recovery_store(source, destination, *, restore=False):
    """Verify a consistent SQLite export or restore to a fresh path under hold."""
    source, destination = Path(source).resolve(), Path(destination).resolve()
    if destination.suffix != ".sqlite3" or source == destination:
        raise ValueError("Recovery copy requires a new SQLite destination")
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as reader:
        reader.execute("BEGIN")
        if reader.execute("SELECT 1 FROM sqlite_schema WHERE name='v8_recovery_meta'").fetchone() is None:
            raise ValueError("Source is not a recovery store")
        destination.touch(exist_ok=False, mode=0o600)
        with closing(sqlite3.connect(destination)) as writer, writer:
            reader.backup(writer)
            if (writer.execute("PRAGMA integrity_check").fetchone() != ("ok",)
                    or writer.execute("PRAGMA foreign_key_check").fetchone() is not None
                    or any(before != after for before, after in zip_longest(reader.iterdump(), writer.iterdump()))):
                raise ValueError("Recovery copy verification failed")
            if restore:
                writer.execute("BEGIN IMMEDIATE")
                initialize_confirmation(writer)
                writer.execute("UPDATE v8_confirmation_config SET mode='hold'")
                writer.execute("UPDATE v8_confirmation_outbox SET fence=fence+1,lease_ms=0,due_ms=0")
                writer.execute("INSERT INTO v8_confirmation_observation(stamp_ms,reason) "
                               "SELECT last_ms,'restored_under_hold' FROM v8_recovery_meta")
    return destination
