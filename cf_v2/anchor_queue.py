"""Durable single-writer FIFO and idempotent transaction replay."""

import logging
import sqlite3
from collections.abc import Callable
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from time import sleep
from typing import Literal, Protocol

from cf_v2.hash_chain import MAX_POSITION
from cf_v2.hash_provider import Digest

LOGGER = logging.getLogger(__name__)


class RetryableAnchorError(RuntimeError):
    """The writer can retry the same durable operation."""


class PermanentAnchorError(RuntimeError):
    """The queue halted on a contract rejection or failed receipt."""


@dataclass(frozen=True, slots=True)
class AnchorOperation:
    kind: Literal["event", "batch"]
    digest: Digest
    previous: Digest | None
    leaf_count: int | None = None

    def __post_init__(self) -> None:
        if type(self.digest) is not Digest:
            raise ValueError("Invalid anchor digest")
        if self.previous is not None and (
            type(self.previous) is not Digest or self.previous.algorithm != self.digest.algorithm
        ):
            raise ValueError("Invalid previous anchor digest")
        if self.kind == "event" and self.leaf_count is None:
            return
        if self.kind == "batch" and type(self.leaf_count) is int and 1 <= self.leaf_count <= MAX_POSITION:
            return
        raise ValueError("Invalid anchor operation")


@dataclass(frozen=True, slots=True)
class SignedAnchor:
    raw: bytes
    transaction_hash: bytes


class AnchorTransport(Protocol):
    identity: str

    def pending_nonce(self) -> int: ...
    def prepare(self, operation: AnchorOperation, nonce: int) -> SignedAnchor: ...
    def publish(self, transaction: SignedAnchor) -> None: ...
    def outcome(self, transaction: SignedAnchor, operation: AnchorOperation) -> bool | None: ...


class AnchorQueue:
    """Use a dedicated signer and a single migrated SQLite database for its ledger."""

    def __init__(
        self, path: str | Path, transport: AnchorTransport, *, retries: int = 4,
        sleeper: Callable[[float], None] = sleep,
    ) -> None:
        if type(retries) is not int or not 0 <= retries <= 10:
            raise ValueError("Invalid retry count")
        self._uri = Path(path).resolve().as_uri() + "?mode=rw"
        self._transport = transport
        self._retries = retries
        self._sleep = sleeper
        with self._write() as db:
            db.execute("INSERT OR IGNORE INTO v2_anchor_writer VALUES (1, ?)", (transport.identity,))
            identity = db.execute("SELECT identity FROM v2_anchor_writer WHERE singleton = 1").fetchone()[0]
            if identity != transport.identity:
                raise ValueError("Anchor queue belongs to a different ledger or signer")

    @contextmanager
    def _write(self):
        with closing(sqlite3.connect(self._uri, uri=True)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _operation(row: sqlite3.Row) -> AnchorOperation:
        previous = row["previous_digest"]
        return AnchorOperation(
            row["kind"], Digest(row["algorithm"], row["digest"]),
            None if previous is None else Digest(row["previous_algorithm"], previous), row["leaf_count"],
        )

    def enqueue(self, operation: AnchorOperation) -> int:
        with self._write() as db:
            return self._enqueue(db, operation)

    def _enqueue(self, db: sqlite3.Connection, operation: AnchorOperation) -> int:
        previous = operation.previous
        db.execute(
            "INSERT INTO v2_anchor_queue(kind, algorithm, digest, previous_algorithm, previous_digest, leaf_count) "
            "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(kind, algorithm, digest) DO NOTHING",
            (operation.kind, operation.digest.algorithm, operation.digest.hex,
             None if previous is None else previous.algorithm,
             None if previous is None else previous.hex, operation.leaf_count),
        )
        row = db.execute(
            "SELECT * FROM v2_anchor_queue WHERE kind=? AND algorithm=? AND digest=?",
            (operation.kind, operation.digest.algorithm, operation.digest.hex),
        ).fetchone()
        if self._operation(row) != operation:
            raise ValueError("Anchor already queued with different metadata")
        return row["id"]

    def state(self, item: int) -> str:
        with closing(sqlite3.connect(self._uri, uri=True)) as db:
            row = db.execute("SELECT state FROM v2_anchor_queue WHERE id=?", (item,)).fetchone()
        if row is None:
            raise ValueError("Unknown queue item")
        return row[0]

    def _advance(self, item: int, *, prepare: bool) -> bool:
        # Separate durable preparation from any broadcast. The SQL write reservation
        # serializes competing workers even when each worker has its own connection.
        failure = None
        settled = False
        with self._write() as db:
            row = db.execute("SELECT * FROM v2_anchor_queue WHERE id=?", (item,)).fetchone()
            state = row["state"]
            if state == "confirmed":
                return True
            if state == "failed":
                raise PermanentAnchorError("Queue halted at a permanently failed item")
            operation = self._operation(row)
            try:
                if prepare and state == "queued":
                    nonce = self._transport.pending_nonce()
                    prior = db.execute("SELECT max(nonce) FROM v2_anchor_queue WHERE state='confirmed'").fetchone()[0]
                    if prior is not None:
                        nonce = max(nonce, prior + 1)
                    signed = self._transport.prepare(operation, nonce)
                    db.execute(
                        "UPDATE v2_anchor_queue SET state='pending', nonce=?, raw_transaction=?, transaction_hash=? "
                        "WHERE id=?",
                        (nonce, signed.raw, signed.transaction_hash, item),
                    )
                elif not prepare:
                    signed = SignedAnchor(row["raw_transaction"], row["transaction_hash"])
                    result = self._transport.outcome(signed, operation)
                    if result is None:
                        self._transport.publish(signed)
                        result = self._transport.outcome(signed, operation)
                    if result is False:
                        raise PermanentAnchorError("Anchor transaction or receipt failed")
                    if result is None:
                        raise RetryableAnchorError("Anchor receipt is pending")
                    db.execute("UPDATE v2_anchor_queue SET state='confirmed' WHERE id=?", (item,))
                    settled = True
            except PermanentAnchorError as exc:
                db.execute(
                    "UPDATE v2_anchor_queue SET state='failed', failure='permanent' WHERE id=?", (item,),
                )
                failure = exc
        if failure is not None:
            raise failure
        return settled

    def run_one(self) -> int | None:
        with closing(sqlite3.connect(self._uri, uri=True)) as db:
            row = db.execute("SELECT id FROM v2_anchor_queue WHERE state!='confirmed' ORDER BY id LIMIT 1").fetchone()
        if row is None:
            return None
        item = row[0]
        for attempt in range(self._retries + 1):
            try:
                self._advance(item, prepare=True)
                if self._advance(item, prepare=False):
                    return item
            except RetryableAnchorError:
                if attempt == self._retries:
                    raise
                delay = min(0.25 * 2**attempt, 4.0)
                LOGGER.warning("Anchor queue item %d retry %d in %.2fs", item, attempt + 1, delay)
                self._sleep(delay)
        raise RuntimeError("Anchor queue did not settle")
