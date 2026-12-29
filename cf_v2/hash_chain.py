"""Transactional SQLite evidence chains and verification against an external head."""

import sqlite3
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from cf_v2.canonical import canonical_bytes, parse_json
from cf_v2.hash_provider import SECONDARY_ALGORITHM, Digest, HashProvider, PayloadType

MAX_POSITION = (1 << 63) - 1

_CREATE_HEAD = """
CREATE TABLE IF NOT EXISTS v2_chain_head (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    algorithm TEXT NOT NULL,
    dual_hash INTEGER NOT NULL CHECK (dual_hash IN (0, 1)),
    position INTEGER NOT NULL CHECK (position >= 0),
    digest TEXT,
    CHECK ((position = 0) = (digest IS NULL))
)
"""
_CREATE_EVENTS = """
CREATE TABLE IF NOT EXISTS v2_chain_events (
    position INTEGER PRIMARY KEY CHECK (position > 0),
    evidence BLOB NOT NULL,
    prev_hash TEXT,
    digest TEXT NOT NULL,
    secondary_digest TEXT,
    CHECK ((position = 1) = (prev_hash IS NULL))
)
"""


class ChainConflict(ValueError):
    """The supplied head is stale or the configured chain policy disagrees."""


@dataclass(frozen=True, slots=True)
class ChainHead:
    position: int
    digest: Digest | None

    def __post_init__(self) -> None:
        if type(self.position) is not int or not 0 <= self.position <= MAX_POSITION:
            raise ValueError("Invalid chain position")
        if (self.position == 0 and self.digest is not None) or (
            self.position > 0 and type(self.digest) is not Digest
        ):
            raise ValueError("Invalid chain head digest")


GENESIS = ChainHead(0, None)


@dataclass(frozen=True, slots=True)
class ChainRecord:
    position: int
    evidence: bytes
    prev_hash: Digest | None
    digest: Digest
    secondary_digest: Digest | None


def _event_payload(
    position: int, evidence: object, prev_hash: Digest | None, dual_hash: bool
) -> bytes:
    return canonical_bytes(
        {
            "position": position,
            "prev_hash": None if prev_hash is None else prev_hash.hex,
            "dual_hash": dual_hash,
            "evidence": evidence,
        }
    )


def record_matches(record: ChainRecord, provider: HashProvider) -> bool:
    try:
        evidence = parse_json(record.evidence)
        if canonical_bytes(evidence) != record.evidence:
            return False
        payload = _event_payload(record.position, evidence, record.prev_hash, provider.dual_hash)
    except ValueError:
        return False
    return provider.matches(payload, PayloadType.CHAIN_EVENT, record.digest, record.secondary_digest)


def verify_chain(
    records: Iterable[ChainRecord], trusted_head: ChainHead, provider: HashProvider
) -> bool:
    """Verify a complete ordered sequence through an independently obtained head."""
    head = GENESIS
    for record in records:
        if (
            type(record.position) is not int
            or record.position != head.position + 1
            or record.position > trusted_head.position
            or record.prev_hash != head.digest
        ):
            return False
        if not record_matches(record, provider):
            return False
        head = ChainHead(record.position, record.digest)
    return head == trusted_head


class SQLiteHashChain:
    """One ordered chain per database. Construction performs no database writes."""

    def __init__(self, path: str | Path, provider: HashProvider) -> None:
        self._path = path
        self._provider = provider

    def initialize(self) -> None:
        with closing(sqlite3.connect(self._path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._initialize(db)

    def _initialize(self, db: sqlite3.Connection) -> None:
        schema_count = db.execute(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' "
            "AND name IN ('v2_chain_head', 'v2_chain_events')"
        ).fetchone()[0]
        if schema_count == 1:
            raise ChainConflict("Chain database schema is incomplete")
        if schema_count == 0:
            db.execute(_CREATE_HEAD)
            db.execute(_CREATE_EVENTS)
            db.execute(
                "INSERT INTO v2_chain_head VALUES (1, ?, ?, 0, NULL)",
                (self._provider.algorithm.value, self._provider.dual_hash),
            )
        self._read_head(db)

    def _connect(self) -> sqlite3.Connection:
        uri = Path(self._path).resolve().as_uri() + "?mode=rw"
        return sqlite3.connect(uri, uri=True)

    def _read_head(self, db: sqlite3.Connection) -> ChainHead:
        row = db.execute(
            "SELECT algorithm, dual_hash, position, digest FROM v2_chain_head WHERE singleton = 1"
        ).fetchone()
        if row is None:
            raise ChainConflict("Chain head is missing")
        algorithm, dual_hash, position, digest = row
        if algorithm != self._provider.algorithm or dual_hash != self._provider.dual_hash:
            raise ChainConflict("Database chain policy differs from configured policy")
        return ChainHead(position, self._stored_digest(digest))

    def _stored_digest(self, value: str | None) -> Digest | None:
        return None if value is None else Digest(self._provider.algorithm, value)

    def head(self) -> ChainHead:
        """Return the local head for compare-and-set. An external head is needed to verify."""
        with closing(self._connect()) as db:
            return self._read_head(db)

    def append(self, evidence: object, *, expected_head: ChainHead) -> ChainRecord:
        stored = canonical_bytes(evidence)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            return self._append_canonical(db, stored, expected_head)

    def _append_canonical(
        self, db: sqlite3.Connection, stored: bytes, expected_head: ChainHead,
    ) -> ChainRecord:
        if self._read_head(db) != expected_head:
            raise ChainConflict("Previous chain head does not match")
        position = expected_head.position + 1
        if position > MAX_POSITION:
            raise ChainConflict("Chain has reached its position limit")
        payload = _event_payload(position, parse_json(stored), expected_head.digest, self._provider.dual_hash)
        digest, secondary = self._provider.digest_pair(payload, PayloadType.CHAIN_EVENT)
        previous = None if expected_head.digest is None else expected_head.digest.hex

        db.execute(
            "INSERT INTO v2_chain_events VALUES (?, ?, ?, ?, ?)",
            (position, stored, previous, digest.hex, None if secondary is None else secondary.hex),
        )
        updated = db.execute(
            "UPDATE v2_chain_head SET position = ?, digest = ? "
            "WHERE singleton = 1 AND position = ? AND digest IS ?",
            (position, digest.hex, expected_head.position, previous),
        )
        if updated.rowcount != 1:
            raise ChainConflict("Previous chain head does not match")
        return ChainRecord(position, stored, expected_head.digest, digest, secondary)

    def verify(self, trusted_head: ChainHead) -> bool:
        """Read the head and records in the same SQLite snapshot."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            try:
                if self._read_head(db) != trusted_head:
                    return False
                rows = db.execute(
                    "SELECT position, evidence, prev_hash, digest, secondary_digest "
                    "FROM v2_chain_events ORDER BY position"
                )
                records = (
                    ChainRecord(
                        position,
                        evidence,
                        self._stored_digest(previous),
                        Digest(self._provider.algorithm, digest),
                        None if secondary is None else Digest(SECONDARY_ALGORITHM, secondary),
                    )
                    for position, evidence, previous, digest, secondary in rows
                )
                return verify_chain(records, trusted_head, self._provider)
            except ValueError:
                return False
