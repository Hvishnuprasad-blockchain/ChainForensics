"""Add or roll back the V2 SQLite evidence and anchoring tables."""

import sqlite3
from contextlib import closing
from pathlib import Path

from cf_v2.hash_chain import SQLiteHashChain
from cf_v2.hash_provider import HashProvider


def migrate_up(path: str | Path, provider: HashProvider) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        SQLiteHashChain(path, provider)._initialize(db)
        db.execute("""
            CREATE TABLE IF NOT EXISTS v2_anchor_writer (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                identity TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS v2_anchor_queue (
                id INTEGER PRIMARY KEY,
                kind TEXT NOT NULL CHECK (kind IN ('event', 'batch')),
                algorithm TEXT NOT NULL,
                digest TEXT NOT NULL,
                previous_algorithm TEXT,
                previous_digest TEXT,
                leaf_count INTEGER,
                state TEXT NOT NULL DEFAULT 'queued'
                    CHECK (state IN ('queued', 'pending', 'confirmed', 'failed')),
                nonce INTEGER,
                raw_transaction BLOB,
                transaction_hash BLOB,
                failure TEXT,
                UNIQUE (kind, algorithm, digest)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS v2_logging_config (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                mode TEXT NOT NULL,
                parameter INTEGER,
                closed INTEGER NOT NULL DEFAULT 0 CHECK (closed IN (0, 1))
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS v2_logging_batches (
                id INTEGER PRIMARY KEY,
                flush_ns INTEGER NOT NULL,
                root_item INTEGER UNIQUE REFERENCES v2_anchor_queue(id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS v2_logging_events (
                position INTEGER PRIMARY KEY REFERENCES v2_chain_events(position),
                event_id TEXT NOT NULL UNIQUE,
                accepted_ns INTEGER NOT NULL,
                batch_id INTEGER REFERENCES v2_logging_batches(id),
                anchor_item INTEGER UNIQUE REFERENCES v2_anchor_queue(id),
                CHECK ((batch_id IS NULL) = (anchor_item IS NULL))
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS v2_logging_pending ON v2_logging_events(position) WHERE batch_id IS NULL")


def migrate_down(path: str | Path) -> None:
    uri = Path(path).resolve().as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DROP TABLE IF EXISTS v2_logging_events")
        db.execute("DROP TABLE IF EXISTS v2_logging_batches")
        db.execute("DROP TABLE IF EXISTS v2_logging_config")
        db.execute("DROP TABLE IF EXISTS v2_anchor_queue")
        db.execute("DROP TABLE IF EXISTS v2_anchor_writer")
        db.execute("DROP TABLE IF EXISTS v2_chain_events")
        db.execute("DROP TABLE IF EXISTS v2_chain_head")
