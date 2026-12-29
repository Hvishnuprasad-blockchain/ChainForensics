"""Read-only comparison of local evidence and independently confirmed ledger state."""

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from cf_v2.anchor_queue import RetryableAnchorError
from cf_v2.hash_chain import ChainHead, ChainRecord, record_matches
from cf_v2.hash_provider import ALGORITHM_IDS, SECONDARY_ALGORITHM, Digest, HashProvider
from cf_v2.ledger_client import LedgerSnapshot
from cf_v2.merkle import MerkleTree


class SnapshotReader(Protocol):
    def snapshot(self) -> LedgerSnapshot: ...


@dataclass(frozen=True, slots=True)
class Finding:
    status: Literal["violation", "pending", "unavailable"]
    code: str
    position: int | None = None


def compare_confirmed_head(uri, provider, algorithm_id, position, digest):
    """Compare the confirmed head with its local prefix using the V2 digest type."""
    if algorithm_id != ALGORITHM_IDS[provider.algorithm]:
        return "local_policy_mismatch"
    with closing(sqlite3.connect(uri, uri=True)) as db, db:
        db.execute("BEGIN")
        local = db.execute(
            "SELECT algorithm, position, digest FROM v2_chain_head WHERE singleton=1"
        ).fetchone()
        if local is None or local[0] != provider.algorithm:
            return "local_policy_mismatch"
        if local[1] < position:
            return "confirmed_head_mismatch"
        if position == 0:
            return None if digest is None else "confirmed_head_mismatch"
        record = db.execute("SELECT digest FROM v2_chain_events WHERE position=?", (position,)).fetchone()
    if record is None or Digest(provider.algorithm, record[0]) != digest:
        return "confirmed_head_mismatch"
    if local[1] == position and Digest(provider.algorithm, local[2]) != digest:
        return "chain_head_mismatch"
    return None


def _local(path: str | Path, provider: HashProvider):
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    findings = []
    records = {}
    with closing(sqlite3.connect(uri, uri=True)) as db, db:
        db.execute("BEGIN")
        row = db.execute(
            "SELECT algorithm, dual_hash, position, digest FROM v2_chain_head WHERE singleton=1"
        ).fetchone()
        head = None
        if row is None:
            findings.append(Finding("violation", "local_head_missing"))
        elif (row[0], row[1]) != (provider.algorithm, provider.dual_hash):
            findings.append(Finding("violation", "local_policy_mismatch"))
        else:
            try:
                head = ChainHead(row[2], None if row[3] is None else Digest(provider.algorithm, row[3]))
            except ValueError:
                findings.append(Finding("violation", "local_head_malformed"))
        for position, evidence, previous, digest, secondary in db.execute(
            "SELECT position, evidence, prev_hash, digest, secondary_digest FROM v2_chain_events ORDER BY position"
        ):
            try:
                if type(evidence) is not bytes:
                    raise ValueError("Invalid stored evidence bytes")
                records[position] = ChainRecord(
                    position, evidence, None if previous is None else Digest(provider.algorithm, previous),
                    Digest(provider.algorithm, digest), None if secondary is None else Digest(SECONDARY_ALGORITHM, secondary),
                )
            except ValueError:
                findings.append(Finding("violation", "record_malformed", position))
    return head, records, findings


def reconcile(path: str | Path, provider: HashProvider, reader: SnapshotReader) -> tuple[Finding, ...]:
    try:
        ledger = reader.snapshot()
    except (RetryableAnchorError, ValueError):
        return (Finding("unavailable", "ledger_unavailable"),)
    try:
        local_head, records, findings = _local(path, provider)
    except sqlite3.Error:
        return (Finding("unavailable", "database_unavailable"),)

    anchor_by_position = {anchor.position: anchor for anchor in ledger.events}
    anchor_positions = {anchor.digest: anchor.position for anchor in ledger.events}
    if len(anchor_by_position) != ledger.head.position:
        findings.append(Finding("unavailable", "event_anchors_missing"))
    if ledger.head.position:
        tip = anchor_by_position.get(ledger.head.position)
        if tip is None or tip.digest != ledger.head.digest:
            findings.append(Finding("unavailable", "anchor_head_mismatch", ledger.head.position))

    for position, anchor in sorted(anchor_by_position.items()):
        previous = anchor_by_position.get(position - 1)
        if (position == 1 and anchor.previous is not None) or (previous and anchor.previous != previous.digest):
            findings.append(Finding("violation", "anchor_continuity_mismatch", position))
        if position not in records:
            findings.append(Finding("violation", "record_missing", position))

    for position, record in records.items():
        anchor = anchor_by_position.get(position)
        origin = anchor_positions.get(record.digest)
        if origin is not None and origin != position:
            findings.append(Finding("violation", "record_reordered", position))
        elif anchor is not None and record.digest != anchor.digest:
            findings.append(Finding("violation", "record_inserted_or_replaced", position))
        if not record_matches(record, provider) or (anchor is not None and anchor.previous != record.prev_hash):
            findings.append(Finding("violation", "record_altered", position))
        if position > ledger.head.position and origin is None:
            previous = records.get(position - 1)
            digest = previous.digest if previous is not None else None
            if (position > 1 and previous is None) or record.prev_hash != digest:
                findings.append(Finding("violation", "local_chain_discontinuity", position))
            elif local_head is not None and position > local_head.position:
                findings.append(Finding("violation", "record_beyond_local_head", position))
            else:
                findings.append(Finding("pending", "event_unanchored", position))

    if local_head is not None:
        tip_position = max(records, default=0)
        tip_digest = records[tip_position].digest if tip_position else None
        if (local_head.position, local_head.digest) != (tip_position, tip_digest) or (
            local_head.position <= ledger.head.position and local_head != ledger.head
        ):
            findings.append(Finding("violation", "chain_head_mismatch", local_head.position))
    if ledger.head.position:
        record = records.get(ledger.head.position)
        if record is None or record.digest != ledger.head.digest:
            findings.append(Finding("violation", "confirmed_head_mismatch", ledger.head.position))

    root = None
    number = last = 0
    for batch in ledger.batches:
        if (
            batch.number != number + 1 or batch.previous != root or batch.first_event != last + 1
            or batch.leaf_count < 1 or batch.last_event - batch.first_event + 1 != batch.leaf_count
            or batch.last_event > ledger.head.position
        ):
            findings.append(Finding("violation", "batch_anchor_continuity_mismatch", batch.number))
        leaves = [record.evidence for position, record in records.items()
                  if batch.first_event <= position <= batch.last_event]
        if len(leaves) != batch.leaf_count:
            findings.append(Finding("unavailable", "batch_records_missing", batch.number))
        elif MerkleTree(leaves, HashProvider(batch.root.algorithm)).root != batch.root:
            findings.append(Finding("violation", "batch_root_mismatch", batch.number))
        root, number, last = batch.root, batch.number, batch.last_event
    if (root, number, last) != ledger.batch_head:
        findings.append(Finding("unavailable", "batch_anchor_head_mismatch"))
    return tuple(findings)
