"""Authenticated V7 coverage view for declared controls and fresh health."""

import sqlite3
from contextlib import closing
from pathlib import Path
from time import monotonic
from typing import Literal

from pydantic import ValidationError

from cf_v2.gateway.policy import Route
from cf_v2.health.components import INVENTORY, Counter, Heartbeat, Seconds, Status, utc_now
from cf_v2.security_event import EventModel, Timestamp

COVERAGE_ROUTE = Route("/api/v2/security/coverage", permission="read", schema="empty", deadline=2)
ROOT = Path(__file__).resolve().parents[2]


class CoverageRow(EventModel):
    entry_point: str
    example_attacks: str
    prevent_control: str
    detect_control: str
    owning_sprint: str
    test_id: str
    status: str


class Matrix(EventModel):
    schema_version: Literal[1]
    rows: tuple[CoverageRow, ...]

    def model_post_init(self, _context):
        ids = [row.test_id for row in self.rows]
        if not 0 < len(ids) <= 256 or len(ids) != len(set(ids)) or any(not ident for ident in ids):
            raise ValueError("Invalid coverage test inventory")
        if any(not value.strip() for row in self.rows for value in row.model_dump().values()):
            raise ValueError("Incomplete static coverage record")


class LiveComponent(EventModel):
    id: str
    enabled: bool
    status: Status
    heartbeat: Timestamp | None = None
    freshness: Literal["disabled", "fresh", "stale", "unavailable"]
    queue_depth: Counter | None = None
    dropped: Counter | None = None
    block_lag: Counter | None = None
    oldest_work_seconds: Seconds | None = None
    blind_spot: bool | None = None


class CoverageResponse(EventModel):
    schema_version: Literal[1] = 1
    declared: Matrix
    live: Literal["available", "unavailable"]
    components: tuple[LiveComponent, ...]
    limits: dict[str, str]


LIMITS = {
    "AS-WALLET": "Policy-confirmed canonical activity. Pending and untraced internal activity is outside scope.",
    "AS-WALLET-REORG": "Recovery is bounded by configured retained blocks.",
    "AS-WALLET-POISON": "Address similarity and dust are investigative signals.",
    "AS-WALLET-USER": "Only configured assets, addresses and supported event forms are monitored.",
    "AS-GATEWAY": "Application-layer controls for routes registered with the protected launcher.",
    "V7-CAMPAIGN": "Approved sequences require explicit, valid relationship evidence.",
    "V7-HEALTH": "A single sentinel shares its host and can lose access to storage or the provider.",
    "V7-COVERAGE": "Static records describe declared scope. Live fields are sampled and can be stale.",
}


class Coverage:
    def __init__(self, reporter, sentinel_path, matrix_path=ROOT / "coverage_matrix.json"):
        self.reporter = reporter
        self.sentinel_uri = Path(sentinel_path).resolve().as_uri() + "?mode=ro"
        with Path(matrix_path).open("rb") as source:
            frozen = source.read(262145)
        if len(frozen) > 262144:
            raise ValueError("Coverage matrix exceeds response limit")
        self.matrix = Matrix.model_validate_json(frozen)
        self.limits = {key: LIMITS[key] for key in (row.test_id for row in self.matrix.rows) if key in LIMITS}

    def blinding(self):
        with closing(sqlite3.connect(self.sentinel_uri, uri=True, timeout=.2)) as db:
            session = db.execute("SELECT boot,swept FROM sentinel_session WHERE singleton=1").fetchone()
            if not session or session[0] != self.reporter.boot or not 0 <= monotonic() - session[1] < (
                self.reporter.deployment.stale_after
            ):
                return None
            return {row[0] for row in db.execute("SELECT DISTINCT component FROM sentinel_fault WHERE active=1")}

    def get(self):
        try:
            observations = self.reporter.store.latest(self.reporter.boot)
        except (sqlite3.Error, ValidationError):
            observations = None
        try:
            active = self.blinding()
        except sqlite3.Error:
            active = None
        now, wall = monotonic(), utc_now()
        return CoverageResponse(
            declared=self.matrix, live="available" if observations is not None and active is not None else "unavailable",
            components=tuple(self.component(key, (observations or {}).get(key), active, now, wall)
                             for key in sorted(INVENTORY)),
            limits=self.limits)

    def component(self, key, beat: Heartbeat | None, active, now, wall):
        if key not in self.reporter.deployment.enabled:
            return LiveComponent(id=key, enabled=False, status="disabled", freshness="disabled", blind_spot=False)
        blind = key in active if active is not None else None
        if beat is None:
            return LiveComponent(id=key, enabled=True, status="unknown", freshness="unavailable", blind_spot=blind)
        age = now - beat.monotonic
        stale = (beat.boot != self.reporter.boot or age < 0 or age >= self.reporter.deployment.stale_after
                 or abs((wall - beat.observed).total_seconds() - age) > 10)
        status = "unknown" if stale or (beat.status == "healthy" and active is None) else beat.status
        if status == "healthy" and blind:
            status = "degraded"
        return LiveComponent(id=key, enabled=True, status=status, freshness="stale" if stale else "fresh",
                             heartbeat=beat.observed, queue_depth=beat.depth, dropped=beat.dropped,
                             block_lag=beat.lag_blocks, oldest_work_seconds=beat.oldest_seconds, blind_spot=blind)
