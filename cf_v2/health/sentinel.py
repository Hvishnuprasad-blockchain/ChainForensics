"""Independent V7 sentinel. Run with python -m cf_v2.health.sentinel."""

import asyncio
import logging
import os
import signal
import sqlite3
from contextlib import closing, contextmanager
from time import monotonic, time
from typing import Literal

from pydantic import ValidationError

from cf_v2.correlation import identity
from cf_v2.flags import Switch, load_flags
from cf_v2.health.components import (
    Code, Counter, HeartbeatStore, Reporter, Sample, Seconds, configured_deployment, dedicated_path, local_boot, utc_now,
)
from cf_v2.notification_channels import TelegramSender
from cf_v2.security_event import EventModel, Reference, Timestamp

LOG = logging.getLogger(__name__)
IMMEDIATE = frozenset({"missing", "stale", "failed", "degraded", "dropped", "clock_anomaly", "store_unavailable"})
SCHEMA = """
CREATE TABLE IF NOT EXISTS sentinel_session (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), boot TEXT NOT NULL, started REAL NOT NULL, swept REAL
);
CREATE TABLE IF NOT EXISTS sentinel_drop (
    component TEXT PRIMARY KEY, instance TEXT NOT NULL, count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sentinel_fault (
    component TEXT NOT NULL, reason TEXT NOT NULL, episode INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 0, hits INTEGER NOT NULL DEFAULT 0, healthy_since REAL,
    last_notice REAL, PRIMARY KEY(component,reason)
);
CREATE TABLE IF NOT EXISTS sentinel_outbox (
    id TEXT PRIMARY KEY, payload TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, due REAL NOT NULL,
    notification TEXT NOT NULL DEFAULT 'pending', ack REAL, evidence_accepted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sentinel_pending ON sentinel_outbox(notification,due);
"""


class SentinelAlert(EventModel):
    schema_version: Literal[1] = 1
    kind: Literal["sentinel_alert"] = "sentinel_alert"
    id: Reference
    component: Code
    reason: Code
    episode: Counter
    transition: Literal["open", "reminder", "recovered"]
    observed: Timestamp
    detected_monotonic: Seconds
    heartbeat_instance: Code | None = None


class Sentinel:
    def __init__(self, heartbeat_store, path, deployment, boot=None):
        self.heartbeats, self.path, self.config = heartbeat_store, path, deployment
        self.boot = boot or local_boot()
        self.sweeps = 0
        self.deliveries = 0
        self.delivery_errors = 0
        self.last_failure = None
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)

    def connect(self):
        return sqlite3.connect(self.path, timeout=.5)

    @contextmanager
    def write(self):
        with closing(self.connect()) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db

    def conditions(self, beat, started, now, wall):
        if beat is None:
            return {"missing"} if now - started >= self.config.startup_grace else set()
        if beat.boot != self.boot or beat.monotonic > now or abs(
            wall.timestamp() - beat.observed.timestamp() - (now - beat.monotonic)
        ) > 10:
            return {"clock_anomaly"} if now - started >= self.config.startup_grace else set()
        if now - beat.monotonic >= self.config.stale_after:
            return {"stale"}
        if beat.status in ("failed", "degraded"):
            return {beat.status}
        if beat.status in ("unknown", "disabled") and now - started >= self.config.startup_grace:
            return {"unknown"}
        if beat.status == "starting":
            return {"unknown"} if now - beat.launched >= self.config.startup_grace else set()
        if beat.work != "busy":
            return set()
        faults = set()
        if beat.pending_since is not None:
            threshold = 35. if beat.component == "telegram_poller" else self.config.stall_after
            if now - max(beat.pending_since, beat.progress or beat.launched) >= threshold:
                faults.add("stalled")
        if beat.component != "telegram_poller":
            threshold = self.config.anchor_after if beat.component == "anchoring_writer" else self.config.queue_after
            if beat.oldest_seconds > threshold:
                faults.add("queue_lag")
        if beat.lag_blocks is not None and beat.lag_blocks > self.config.wallet_lag:
            faults.add("block_lag")
        return faults

    def counters(self, db, beat):
        prior = db.execute("SELECT instance,count FROM sentinel_drop WHERE component=?", (beat.component,)).fetchone()
        db.execute("""INSERT INTO sentinel_drop VALUES (?,?,?)
                      ON CONFLICT(component) DO UPDATE SET instance=excluded.instance,count=excluded.count""",
                   (beat.component, beat.instance, beat.dropped))
        if prior is None or prior["instance"] != beat.instance:
            return beat.dropped > 0
        return beat.dropped > prior["count"]

    def enqueue(self, db, component, reason, episode, transition, beat, now, wall):
        ident = identity("sentinel", component, reason, episode, transition,
                         round(now, 6) if transition == "reminder" else None)
        event = SentinelAlert(id=ident, component=component, reason=reason, episode=episode,
                              transition=transition, observed=wall, detected_monotonic=now,
                              heartbeat_instance=beat.instance if beat else None)
        db.execute("INSERT OR IGNORE INTO sentinel_outbox(id,payload,due) VALUES (?,?,?)",
                   (event.id, event.model_dump_json(), wall.timestamp()))

    def sweep(self, now=None, wall=None):
        now = monotonic() if now is None else now
        wall = utc_now() if wall is None else wall
        try:
            latest = self.heartbeats.latest(self.boot)
        except (sqlite3.Error, ValidationError):
            latest = None
        with self.write() as db:
            session = db.execute("SELECT boot,started FROM sentinel_session WHERE singleton=1").fetchone()
            started = session["started"] if session and session["boot"] == self.boot else now
            if session and session["boot"] != self.boot:
                db.execute("UPDATE sentinel_fault SET hits=0,healthy_since=NULL,last_notice=NULL")
            db.execute("""INSERT INTO sentinel_session VALUES (1,?,?,?)
                          ON CONFLICT(singleton) DO UPDATE SET boot=excluded.boot,started=excluded.started,
                          swept=excluded.swept""", (self.boot, started, now))
            evaluated = self.config.enabled - {"sentinel_evaluator", "sentinel_delivery"}
            for component in sorted(evaluated | {"heartbeat_store"}):
                beat = latest.get(component) if latest else None
                if component == "heartbeat_store":
                    faults = {"store_unavailable"} if latest is None else set()
                elif latest is None:
                    continue
                else:
                    faults = self.conditions(beat, started, now, wall)
                    if beat and beat.boot == self.boot and self.counters(db, beat):
                        faults.add("dropped")
                self.reconcile(db, component, beat, faults, now, wall)
        self.sweeps += 1

    def reconcile(self, db, component, beat, faults, now, wall):
        current = {row["reason"]: row for row in db.execute("SELECT * FROM sentinel_fault WHERE component=?",
                                                          (component,))}
        can_recover = not faults and (component == "heartbeat_store" or
                                      (beat is not None and beat.status == "healthy" and beat.boot == self.boot))
        for reason in sorted(set(current) | faults):
            row = current.get(reason)
            active = bool(row and row["active"])
            episode = row["episode"] if row else 0
            hits = row["hits"] if row else 0
            healthy = row["healthy_since"] if row else None
            notice = row["last_notice"] if row else None
            if reason in faults:
                hits += 1
                healthy = None
                if not active and (hits >= 2 or reason in IMMEDIATE):
                    episode += 1
                    active = True
                    notice = now
                    self.enqueue(db, component, reason, episode, "open", beat, now, wall)
                elif active and (notice is None or now - notice >= self.config.reminder_after):
                    notice = now
                    self.enqueue(db, component, reason, episode, "reminder", beat, now, wall)
            elif active and can_recover:
                healthy = now if healthy is None else healthy
                if now - healthy >= 2.:
                    self.enqueue(db, component, reason, episode, "recovered", beat, now, wall)
                    active, hits, healthy = False, 0, None
            else:
                hits, healthy = 0, None
            db.execute("""INSERT INTO sentinel_fault VALUES (?,?,?,?,?,?,?)
                          ON CONFLICT(component,reason) DO UPDATE SET episode=excluded.episode,active=excluded.active,
                          hits=excluded.hits,healthy_since=excluded.healthy_since,last_notice=excluded.last_notice""",
                       (component, reason, episode, int(active), hits, healthy, notice))

    def active(self):
        with closing(self.connect()) as db:
            return {row[0] for row in db.execute("SELECT DISTINCT component FROM sentinel_fault WHERE active=1")}

    def next_delivery(self, now):
        with closing(self.connect()) as db:
            return db.execute("""SELECT id,payload,attempts FROM sentinel_outbox
                                 WHERE notification='pending' AND due<=? ORDER BY rowid LIMIT 1""", (now,)).fetchone()

    async def deliver_one(self, send, timeout=1.):
        work = await asyncio.to_thread(self.next_delivery, time())
        if work is None:
            return False
        ident, payload, attempts = work
        try:
            await asyncio.wait_for(send(payload), timeout)
        except Exception:
            self.delivery_errors += 1
            self.last_failure = "independent_delivery_failed"
            await asyncio.to_thread(self.settle, ident, attempts + 1, False)
        else:
            self.last_failure = None
            self.deliveries += 1
            await asyncio.to_thread(self.settle, ident, attempts + 1, True)
        return True

    def settle(self, ident, attempts, success):
        now = time()
        status = "acknowledged" if success else "failed" if attempts >= 4 else "pending"
        with self.write() as db:
            db.execute("""UPDATE sentinel_outbox SET notification=?,attempts=?,due=?,ack=?
                          WHERE id=? AND notification='pending'""",
                       (status, attempts, now + 2 ** min(attempts, 4), now if success else None, ident))

    async def evaluate_loop(self):
        while True:
            try:
                await asyncio.to_thread(self.sweep)
            except sqlite3.Error:
                LOG.warning("v7_sentinel_state_unavailable")
            await asyncio.sleep(self.config.sweep_seconds)

    async def delivery_loop(self, send):
        while True:
            try:
                for _ in range(32):
                    if not await self.deliver_one(send):
                        break
            except sqlite3.Error:
                LOG.warning("v7_sentinel_outbox_unavailable")
            await asyncio.sleep(self.config.sweep_seconds)


class SentinelImporter:
    def __init__(self, path, logger):
        self.uri_path = path
        self.uri = path.as_uri() + "?mode=rw"
        self.logger = logger
        self.accepted = 0
        self.pending = 0
        self.failure = None

    def step(self):
        with closing(sqlite3.connect(self.uri, uri=True, timeout=.5)) as db:
            rows = db.execute("""SELECT id,payload FROM sentinel_outbox WHERE evidence_accepted=0
                                 ORDER BY rowid LIMIT 32""").fetchall()
        self.pending = len(rows)
        for ident, payload in rows:
            record = SentinelAlert.model_validate_json(payload)
            self.logger.accept(ident, record.model_dump(mode="json"))
            with closing(sqlite3.connect(self.uri, uri=True, timeout=.5)) as db, db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("UPDATE sentinel_outbox SET evidence_accepted=1 WHERE id=?", (ident,))
            self.pending -= 1
            self.accepted += 1

    async def run(self):
        while True:
            try:
                await asyncio.to_thread(self.step)
                self.failure = None
            except (sqlite3.Error, ValueError):
                if self.failure is None:
                    LOG.warning("v7_sentinel_evidence_pending")
                self.failure = "sentinel_evidence_unavailable"
            await asyncio.sleep(.5)


async def serve(env):
    if load_flags(env).health != Switch.ON:
        raise ValueError("Sentinel requires V2_HEALTH=on")
    settings = configured_deployment(env)
    heartbeats = dedicated_path(env["CF_V7_HEARTBEAT_DB"])
    pending = dedicated_path(env["CF_V7_SENTINEL_DB"])
    if heartbeats == pending:
        raise ValueError("Sentinel state and heartbeats require different stores")
    state = Sentinel(HeartbeatStore(heartbeats, create=False), pending, settings)
    reporter = Reporter(HeartbeatStore(heartbeats), settings, state.boot)
    provider = TelegramSender(env["V2_TELEGRAM_BOT_TOKEN"], env["V2_TELEGRAM_ALLOWED_CHAT_IDS"].split(","), timeout=1)
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stopped.set)
        except NotImplementedError:
            signal.signal(sig, lambda *_: loop.call_soon_threadsafe(stopped.set))

    async def send(raw):
        record = SentinelAlert.model_validate_json(raw)
        await provider.send(f"Monitoring {record.transition}: {record.component} {record.reason} ({record.id})")

    tasks = [
        asyncio.create_task(reporter.track("sentinel_evaluator", state.evaluate_loop,
                                          lambda: Sample(work="busy", checkpoint=str(state.sweeps)))),
        asyncio.create_task(reporter.track("sentinel_delivery", lambda: state.delivery_loop(send),
                                          lambda: Sample(checkpoint=str(state.deliveries),
                                                         status="degraded" if state.last_failure else "healthy"))),
    ]
    try:
        stop_task = asyncio.create_task(stopped.wait())
        done, _ = await asyncio.wait([stop_task, *tasks], return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            await task
    finally:
        for task in (*tasks, stop_task):
            task.cancel()
        await asyncio.gather(*tasks, stop_task, return_exceptions=True)
        await provider.client.aclose()


if __name__ == "__main__":
    try:
        asyncio.run(serve(os.environ))
    except (OSError, KeyError, ValueError, sqlite3.Error):
        raise SystemExit("Invalid V7 sentinel configuration or unavailable state store") from None
