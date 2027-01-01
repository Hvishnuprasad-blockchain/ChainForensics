"""Bounded, typed heartbeat storage for separately supervised monitoring."""

import asyncio
import os
import sqlite3
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic, time
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import Field, StringConstraints

from cf_v2.security_event import EventModel, Timestamp

INVENTORY = frozenset({
    "gateway", "upstream", "v1_detector", "flow_replay", "flow_detector", "rpc_jsonl", "rpc_capture",
    "rpc_detector", "gateway_evidence", "main_alerts", "alert_stream", "wallet_watcher", "wallet_delivery",
    "anchoring_writer", "correlation_reader", "campaign_publisher", "telegram_delivery", "telegram_poller",
    "smtp_delivery", "desktop_delivery", "sentinel_evaluator", "sentinel_delivery", "sentinel_importer",
    "legacy_standalone", "offline_analysis",
})
COMPONENTS = INVENTORY | {"heartbeat_store"}
Code = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_.-]{1,96}$")]
Status = Literal["starting", "healthy", "degraded", "failed", "disabled", "unknown"]
Work = Literal["idle", "busy", "complete", "unknown"]
Seconds = Annotated[float, Field(ge=0, allow_inf_nan=False)]
Counter = Annotated[int, Field(ge=0)]
DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS heartbeat (
    component TEXT NOT NULL, instance TEXT NOT NULL, boot TEXT NOT NULL, launched REAL NOT NULL,
    seen REAL NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(component,instance)
);
CREATE TABLE IF NOT EXISTS heartbeat_transition (
    id INTEGER PRIMARY KEY, component TEXT NOT NULL, instance TEXT NOT NULL, received REAL NOT NULL, status TEXT NOT NULL
);
"""


class Deployment(EventModel):
    enabled: frozenset[Code]
    heartbeat_interval: Annotated[float, Field(gt=0, le=10)] = 2.
    sweep_seconds: Annotated[float, Field(gt=0, le=5)] = .5
    startup_grace: Seconds = 6.
    stale_after: Annotated[float, Field(gt=0, le=120)] = 8.
    stall_after: Annotated[float, Field(gt=0, le=120)] = 6.
    queue_after: Annotated[float, Field(gt=0, le=120)] = 5.
    anchor_after: Annotated[float, Field(gt=0, le=600)] = 15.
    wallet_lag: Annotated[int, Field(ge=1, le=1024)] = 8
    reminder_after: Annotated[float, Field(ge=60, le=86400)] = 900.

    def model_post_init(self, _context):
        if self.enabled - INVENTORY or self.stale_after <= self.heartbeat_interval:
            raise ValueError("Invalid V7 deployment inventory or heartbeat cadence")


class Heartbeat(EventModel):
    component: Code
    instance: Code
    boot: Code
    launched: Seconds
    monotonic: Seconds
    observed: Timestamp
    status: Status
    work: Work
    checkpoint: Code | None = None
    progress: Seconds | None = None
    pending_since: Seconds | None = None
    oldest_seconds: Seconds = 0.
    lag_blocks: Counter | None = None
    depth: Counter = 0
    dropped: Counter = 0
    reason: Code | None = None

    def model_post_init(self, _context):
        if self.component not in INVENTORY or self.launched > self.monotonic:
            raise ValueError("Unknown component or invalid launch timestamp")
        if any(value is not None and not self.launched <= value <= self.monotonic
               for value in (self.progress, self.pending_since)):
            raise ValueError("Invalid component progress timestamp")


def utc_now():
    return datetime.now(timezone.utc)


def local_boot():
    if "CF_V7_BOOT_ID" in os.environ:
        return os.environ["CF_V7_BOOT_ID"]
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def dedicated_path(raw):
    path = Path(raw)
    if not path.is_absolute() or path.suffix != ".sqlite3":
        raise ValueError("V7 stores require dedicated absolute .sqlite3 paths")
    return path.resolve()


class HeartbeatStore:
    def __init__(self, path, *, create=True):
        self.path = Path(path).resolve().as_uri() + ("?mode=rwc" if create else "?mode=ro")
        if create:
            with closing(self.connect()) as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.executescript(DB_SCHEMA)

    def connect(self, *, timeout=.2):
        return sqlite3.connect(self.path, uri=True, timeout=timeout)

    def record(self, beat):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT seen,payload FROM heartbeat WHERE component=? AND instance=?",
                                  (beat.component, beat.instance)).fetchone()
            if existing and beat.monotonic <= existing[0]:
                return
            db.execute("""INSERT INTO heartbeat VALUES (?,?,?,?,?,?)
                          ON CONFLICT(component,instance) DO UPDATE SET seen=excluded.seen,payload=excluded.payload""",
                       (beat.component, beat.instance, beat.boot, beat.launched, beat.monotonic, beat.model_dump_json()))
            if existing is None or Heartbeat.model_validate_json(existing[1]).status != beat.status:
                received = beat.observed.timestamp()
                db.execute("INSERT INTO heartbeat_transition(component,instance,received,status) VALUES (?,?,?,?)",
                           (beat.component, beat.instance, received, beat.status))
                db.execute("DELETE FROM heartbeat_transition WHERE received<?", (received - 7 * 86400,))
                db.execute("""DELETE FROM heartbeat_transition WHERE id IN (
                              SELECT id FROM heartbeat_transition ORDER BY id DESC LIMIT -1 OFFSET 10000)""")
            db.execute("""DELETE FROM heartbeat WHERE component=? AND instance IN (
                          SELECT instance FROM heartbeat WHERE component=? ORDER BY launched DESC,instance
                          LIMIT -1 OFFSET 2)""", (beat.component, beat.component))

    def latest(self, boot):
        timeout = .2
        deadline = monotonic() + timeout
        for attempt in range(2):
            try:
                with closing(self.connect(timeout=timeout)) as db:
                    rows = db.execute("""SELECT payload FROM heartbeat
                                         ORDER BY (boot=?) DESC, launched DESC, instance""", (boot,)).fetchall()
                break
            except sqlite3.OperationalError as error:
                timeout = deadline - monotonic()
                if (attempt or timeout <= 0
                        or getattr(error, "sqlite_errorcode", 0) & 0xff != sqlite3.SQLITE_BUSY):
                    raise
        result = {}
        for (payload,) in rows:
            beat = Heartbeat.model_validate_json(payload)
            result.setdefault(beat.component, beat)
        return result


@dataclass(frozen=True)
class Sample:
    work: Work = "unknown"
    status: Status = "healthy"
    checkpoint: str | None = None
    depth: int = 0
    dropped: int = 0
    lag_blocks: int | None = None
    oldest_seconds: float = 0.
    reason: str | None = None


class Reporter:
    def __init__(self, store, deployment, boot=None):
        self.store, self.deployment = store, deployment
        self.boot = boot or local_boot()

    async def track(self, component, work, probe, *, finite=False):
        """Supervise one real job, sampling its progress without keeping it alive."""
        if component not in self.deployment.enabled:
            await work()
            return
        started = monotonic()
        instance = uuid4().hex
        pending = None
        progress = None
        checkpoint = None

        async def report(sample):
            nonlocal pending, progress, checkpoint
            now = monotonic()
            if sample.checkpoint != checkpoint:
                checkpoint, progress = sample.checkpoint, now
            pending = (now if pending is None else pending) if sample.work == "busy" else None
            age = max(sample.oldest_seconds, now - pending if pending is not None and not progress else 0.)
            beat = Heartbeat(component=component, instance=instance, boot=self.boot, launched=started,
                             monotonic=now, observed=utc_now(), status=sample.status, work=sample.work,
                             checkpoint=checkpoint, progress=progress, pending_since=pending, oldest_seconds=age,
                             depth=sample.depth, dropped=sample.dropped, lag_blocks=sample.lag_blocks,
                             reason=sample.reason)
            with suppress(sqlite3.Error):
                await asyncio.to_thread(self.store.record, beat)

        def sample():
            try:
                return probe()
            except Exception:
                return Sample(status="unknown", reason="probe_unavailable")

        task = asyncio.create_task(work())
        try:
            while not task.done():
                await report(sample())
                await asyncio.wait({task}, timeout=self.deployment.heartbeat_interval)
            await task
            if finite:
                # EOF is a deliberate terminal source state for the lifetime of this deployment.
                while True:
                    last = sample()
                    await report(Sample(work="complete", checkpoint=last.checkpoint, dropped=last.dropped))
                    await asyncio.sleep(self.deployment.heartbeat_interval)
            await report(Sample(status="failed", reason="worker_exited"))
        except asyncio.CancelledError:
            raise
        except Exception:
            await report(Sample(status="failed", reason="worker_error"))
            raise
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)


def configured_deployment(env):
    path = Path(env["CF_V7_HEALTH_MANIFEST"])
    with path.open("rb") as manifest:
        raw = manifest.read(32769)
    if len(raw) > 32768:
        raise ValueError("Deployment inventory exceeds size limit")
    return Deployment.model_validate_json(raw)
