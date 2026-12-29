"""Flush policies and crash-safe ingestion into the approved V2 ledger queue."""

import sqlite3
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from time import time_ns
from typing import ClassVar, Protocol

from cf_v2.anchor_queue import AnchorOperation, AnchorQueue, AnchorTransport
from cf_v2.canonical import canonical_bytes
from cf_v2.flags import Flags, LoggingMode, load_flags
from cf_v2.hash_chain import MAX_POSITION, ChainRecord, SQLiteHashChain
from cf_v2.hash_provider import SECONDARY_ALGORITHM, Digest, HashProvider
from cf_v2.merkle import MerkleTree


class LoggingStrategy(Protocol):
    mode: ClassVar[LoggingMode]
    parameter: int | None

    def due(self, count: int, first_ns: int, now_ns: int) -> bool: ...


@dataclass(frozen=True, slots=True)
class Synchronous:
    mode: ClassVar[LoggingMode] = LoggingMode.SYNCHRONOUS
    parameter: ClassVar[None] = None

    def due(self, count: int, first_ns: int, now_ns: int) -> bool:
        return count > 0


@dataclass(frozen=True, slots=True)
class TimeBatched:
    """Flush interval in integer nanoseconds, starting at the first pending event."""

    mode: ClassVar[LoggingMode] = LoggingMode.TIME_BATCHED
    parameter: int

    def __post_init__(self) -> None:
        if type(self.parameter) is not int or not 1 <= self.parameter <= MAX_POSITION:
            raise ValueError("Flush interval must be a positive integer in nanoseconds")

    def due(self, count: int, first_ns: int, now_ns: int) -> bool:
        return now_ns - first_ns >= self.parameter


@dataclass(frozen=True, slots=True)
class SizeBatched:
    mode: ClassVar[LoggingMode] = LoggingMode.SIZE_BATCHED
    parameter: int

    def __post_init__(self) -> None:
        if type(self.parameter) is not int or not 1 <= self.parameter <= MAX_POSITION:
            raise ValueError("Batch size must be a positive integer")

    def due(self, count: int, first_ns: int, now_ns: int) -> bool:
        return count >= self.parameter


class MerkleBatched(SizeBatched):
    __slots__ = ()
    mode: ClassVar[LoggingMode] = LoggingMode.MERKLE_BATCHED


def strategy_for(mode: LoggingMode, *, batch_size: int | None = None,
                 interval_ns: int | None = None) -> LoggingStrategy:
    if not isinstance(mode, LoggingMode) or mode == LoggingMode.OFF:
        raise ValueError("An active V2 logging mode is required")
    if mode == LoggingMode.TIME_BATCHED and batch_size is None:
        return TimeBatched(interval_ns)
    if mode in (LoggingMode.SIZE_BATCHED, LoggingMode.MERKLE_BATCHED) and interval_ns is None:
        return (SizeBatched if mode == LoggingMode.SIZE_BATCHED else MerkleBatched)(batch_size)
    if mode in (LoggingMode.ON, LoggingMode.SYNCHRONOUS) and batch_size is None and interval_ns is None:
        return Synchronous()
    raise ValueError("Logging parameters do not apply to the selected mode")


@dataclass(frozen=True, slots=True)
class AcceptedEvidence:
    record: ChainRecord
    accepted_ns: int
    acknowledged_ns: int


@dataclass(frozen=True, slots=True)
class EventCommitment:
    position: int
    accepted_ns: int
    flush_ns: int | None
    batch: int | None
    event_item: int | None
    commit_item: int | None
    state: str


class EvidenceLogger:
    """Use a dedicated migrated database, signer and approved ledger deployment."""

    def __init__(self, path: str | Path, provider: HashProvider, transport: AnchorTransport,
                 strategy: LoggingStrategy, *, clock_ns: Callable[[], int] = time_ns, retries: int = 4) -> None:
        self._path = Path(path).resolve()
        self._uri = self._path.as_uri() + "?mode=rw"
        self._chain = SQLiteHashChain(path, provider)
        self._provider = provider
        self._strategy = strategy
        self._clock = clock_ns
        with closing(sqlite3.connect(self._uri, uri=True)) as db:
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise RuntimeError("SQLite could not enable write-ahead logging")
        self._queue = AnchorQueue(path, transport, retries=retries)
        with self._queue._write() as db:
            saved = db.execute("SELECT mode, parameter FROM v2_logging_config WHERE singleton=1").fetchone()
            config = (strategy.mode, strategy.parameter)
            head = self._chain._read_head(db)
            if saved is None:
                if head.position or db.execute("SELECT 1 FROM v2_anchor_queue LIMIT 1").fetchone():
                    raise ValueError("Logging requires a dedicated evidence database")
                db.execute("INSERT INTO v2_logging_config(singleton, mode, parameter) VALUES (1, ?, ?)", config)
            elif tuple(saved) != config:
                raise ValueError("Logging policy differs from the durable stream configuration")

    @classmethod
    def from_flags(cls, path: str | Path, transport: AnchorTransport, *, flags: Flags | None = None,
                   batch_size: int | None = None, interval_ns: int | None = None) -> "EvidenceLogger | None":
        selected = load_flags() if flags is None else flags
        if selected.logging_mode == LoggingMode.OFF:
            return None
        strategy = strategy_for(selected.logging_mode, batch_size=batch_size, interval_ns=interval_ns)
        return cls(path, HashProvider.from_flags(selected), transport, strategy)

    def _record(self, row: sqlite3.Row) -> ChainRecord:
        previous = row["prev_hash"]
        secondary = row["secondary_digest"]
        algorithm = self._provider.algorithm
        return ChainRecord(row["position"], row["evidence"],
                           None if previous is None else Digest(algorithm, previous),
                           Digest(algorithm, row["digest"]),
                           None if secondary is None else Digest(SECONDARY_ALGORITHM, secondary))

    def _stage(self, db: sqlite3.Connection, now: int, *, force: bool = False) -> None:
        pending = db.execute(
            "SELECT count(*), min(accepted_ns) FROM v2_logging_events WHERE batch_id IS NULL"
        ).fetchone()
        count, first = pending
        if count == 0 or not (force or self._strategy.due(count, first, now)):
            return
        batch = db.execute("INSERT INTO v2_logging_batches(flush_ns) VALUES (?)", (now,)).lastrowid
        rows = db.execute(
            "SELECT e.* FROM v2_logging_events l JOIN v2_chain_events e USING (position) "
            "WHERE l.batch_id IS NULL ORDER BY e.position"
        ).fetchall()
        if len(rows) != count:
            raise ValueError("Pending evidence does not match the WAL")
        for row in rows:
            record = self._record(row)
            item = self._queue._enqueue(db, AnchorOperation("event", record.digest, record.prev_hash))
            db.execute("UPDATE v2_logging_events SET batch_id=?, anchor_item=? WHERE position=?",
                       (batch, item, record.position))

        if self._strategy.mode == LoggingMode.MERKLE_BATCHED:
            previous = db.execute(
                "SELECT q.digest FROM v2_logging_batches b JOIN v2_anchor_queue q ON q.id=b.root_item "
                "ORDER BY b.id DESC LIMIT 1"
            ).fetchone()
            prior_root = None if previous is None else Digest(self._provider.algorithm, previous[0])
            root = MerkleTree([row["evidence"] for row in rows], self._provider).root
            item = self._queue._enqueue(db, AnchorOperation("batch", root, prior_root, count))
            db.execute("UPDATE v2_logging_batches SET root_item=? WHERE id=?", (item, batch))

    def accept(self, event_id: str, evidence: object) -> AcceptedEvidence:
        """Durably accept one event. A matching retry returns the existing position."""
        if type(event_id) is not str or not 1 <= len(event_id) <= 256:
            raise ValueError("Event ID must contain 1 to 256 characters")
        stored = canonical_bytes({"event_id": event_id, "evidence": evidence})
        with self._queue._write() as db:
            prior = db.execute(
                "SELECT e.*, l.accepted_ns FROM v2_logging_events l JOIN v2_chain_events e USING (position) "
                "WHERE l.event_id=?", (event_id,),
            ).fetchone()
            if prior is not None:
                if prior["evidence"] != stored:
                    raise ValueError("Event ID already names different evidence")
                record, accepted = self._record(prior), prior["accepted_ns"]
            else:
                if db.execute("SELECT closed FROM v2_logging_config WHERE singleton=1").fetchone()[0]:
                    raise ValueError("Evidence stream is closed")
                accepted = self._clock()
                if self._strategy.mode == LoggingMode.TIME_BATCHED:
                    self._stage(db, accepted)
                record = self._chain._append_canonical(db, stored, self._chain._read_head(db))
                db.execute("INSERT INTO v2_logging_events(position, event_id, accepted_ns) VALUES (?, ?, ?)",
                           (record.position, event_id, accepted))
                if self._strategy.mode != LoggingMode.TIME_BATCHED:
                    self._stage(db, self._clock())
        return AcceptedEvidence(record, accepted, self._clock())

    def log(self, event_id: str, evidence: object) -> AcceptedEvidence:
        """Accept and service the FIFO, waiting for confirmation in synchronous mode."""
        result = self.accept(event_id, evidence)
        self.run_ready()
        return result

    def run_ready(self) -> None:
        """Service elapsed deadlines and recover or confirm previously staged operations."""
        with self._queue._write() as db:
            self._stage(db, self._clock())
        self._drain()

    def finish(self) -> None:
        """Durably close the stream and confirm its final, possibly partial, batch."""
        with self._queue._write() as db:
            self._stage(db, self._clock(), force=True)
            db.execute("UPDATE v2_logging_config SET closed=1 WHERE singleton=1")
        self._drain()

    def _drain(self) -> None:
        while self._queue.run_one() is not None:
            pass

    def commitments(self) -> tuple[EventCommitment, ...]:
        with closing(sqlite3.connect(self._uri, uri=True)) as db:
            return tuple(EventCommitment(*row) for row in db.execute("""
                SELECT e.position, e.accepted_ns, b.flush_ns, e.batch_id, e.anchor_item,
                    coalesce(b.root_item, e.anchor_item), coalesce(q.state, 'buffered')
                FROM v2_logging_events e LEFT JOIN v2_logging_batches b ON b.id=e.batch_id
                LEFT JOIN v2_anchor_queue q ON q.id=coalesce(b.root_item, e.anchor_item)
                ORDER BY e.position
            """))

    def anchor_status(self) -> tuple[int, int, float, bool]:
        """Return confirmation progress, backlog age, and terminal state without reading evidence bytes."""
        with closing(sqlite3.connect(self._uri, uri=True)) as db:
            confirmed, pending, oldest, failed = db.execute("""
                SELECT coalesce(max(CASE WHEN a.state='confirmed' THEN e.position END),0),
                       count(CASE WHEN a.state IS NULL OR a.state!='confirmed' THEN 1 END),
                       min(CASE WHEN a.state IS NULL OR a.state!='confirmed' THEN e.accepted_ns END),
                       coalesce(max(a.state='failed'),0)
                FROM v2_logging_events e LEFT JOIN v2_anchor_queue a ON e.anchor_item=a.id
            """).fetchone()
        return confirmed, pending, max(0., (self._clock() - oldest) / 1e9) if oldest is not None else 0., bool(failed)

    def unconfirmed_count(self, limit: int) -> int:
        """Count at most limit unconfirmed events, including batches awaiting their root."""
        with closing(sqlite3.connect(self._uri, uri=True)) as db:
            return db.execute("""
                SELECT count(*) FROM (
                    SELECT 1 FROM v2_logging_events AS e
                    LEFT JOIN v2_logging_batches AS b ON b.id = e.batch_id
                    LEFT JOIN v2_anchor_queue AS q ON q.id = coalesce(b.root_item, e.anchor_item)
                    WHERE q.state IS NULL OR q.state != 'confirmed'
                    LIMIT ?
                )
            """, (limit,)).fetchone()[0]
