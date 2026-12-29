"""Durable alert aggregation and independent notification delivery."""

import asyncio
import json
import sqlite3
from collections import deque
from contextlib import closing, contextmanager
from time import monotonic, time
from typing import Annotated, Literal

from pydantic import Field

from cf_v2.hash_provider import HashProvider
from cf_v2.security_event import EventEntity, EventModel, EventType, Reference, Severity, Timestamp

Channel = Literal["dashboard", "telegram", "smtp", "desktop"]
CHANNELS = ("dashboard", "telegram", "smtp", "desktop")
SEVERITIES = ("unknown", "info", "low", "medium", "high", "critical")


class AlertEvent(EventModel):
    id: Reference
    source: EventEntity
    detection_type: EventType
    severity: Severity
    window: int
    first_detection: Timestamp
    latest_detection: Timestamp
    count: Annotated[int, Field(ge=1)]
    evidence_sample: Reference
    channels: dict[Channel, str]
    campaign_status: Literal["partial", "complete", "closed", "retracted"] | None = Field(
        default=None, exclude_if=lambda value: value is None)


class AlertConfig(EventModel):
    window_seconds: Annotated[int, Field(ge=1, le=86_400)] = 60
    capacity: Annotated[int, Field(ge=1, le=100_000)] = 256
    rate: Annotated[int, Field(ge=1, le=10_000)] = 30
    rate_seconds: Annotated[float, Field(gt=0, le=3600)] = 60.0
    retry_limit: Annotated[int, Field(ge=0, le=10)] = 3
    backoff_seconds: Annotated[float, Field(gt=0, le=300)] = 1.0
    timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 10.0
    digest_seconds: Annotated[float, Field(ge=0, le=3600)] = 0.0
    digest_size: Annotated[int, Field(ge=1, le=100)] = 20
    medium: tuple[Channel, ...] = ("dashboard",)
    high: tuple[Channel, ...] = ("dashboard", "telegram")


SCHEMA = """
CREATE TABLE IF NOT EXISTS v5_groups (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, type TEXT NOT NULL,
    window INTEGER NOT NULL, severity INTEGER NOT NULL, first TEXT NOT NULL,
    latest TEXT NOT NULL, count INTEGER NOT NULL, sample TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS v5_members (
    event TEXT PRIMARY KEY, alert TEXT NOT NULL REFERENCES v5_groups(id)
);
CREATE TABLE IF NOT EXISTS v5_delivery (
    alert TEXT NOT NULL REFERENCES v5_groups(id), channel TEXT NOT NULL,
    state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    t_detect REAL NOT NULL, t_enqueued REAL NOT NULL, due REAL NOT NULL,
    t_started REAL, t_send_ack REAL, failure TEXT,
    PRIMARY KEY(alert, channel)
);
CREATE INDEX IF NOT EXISTS v5_delivery_ready ON v5_delivery(channel, state, due);
CREATE INDEX IF NOT EXISTS v5_groups_latest ON v5_groups(latest DESC, id);
CREATE TABLE IF NOT EXISTS v5_bot_state (bot TEXT PRIMARY KEY, last_update INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS v5_bot_command (bot TEXT NOT NULL, chat TEXT NOT NULL, last REAL NOT NULL,
                                          PRIMARY KEY(bot, chat));
CREATE TABLE IF NOT EXISTS v7_campaign_thread (
    alert TEXT PRIMARY KEY REFERENCES v5_groups(id), revision INTEGER NOT NULL, status TEXT NOT NULL,
    peak INTEGER NOT NULL
);
"""


class AlertStore:
    def __init__(self, path, config, enabled=()):
        self.path, self.config = path, config
        self.enabled = frozenset(enabled) | {"dashboard"}
        with closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)

    @contextmanager
    def transaction(self, *, write=True):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db

    def route(self, severity):
        if severity == "critical":
            return CHANNELS
        if severity in {"medium", "high"}:
            return ("dashboard", *getattr(self.config, severity))
        return ("dashboard",)

    def aggregate(self, event, *, detected=None, now=None):
        now = time() if now is None else now
        detected = now if detected is None else detected
        window = int(event.ts.timestamp() // self.config.window_seconds)
        source = event.entity.model_dump_json()
        scope = [event.details.chain_ref] if event.layer == "wallet" else []
        digest, _ = HashProvider().evidence(["v5_alert", source, event.type, window, *scope])
        identifier = digest.to_bytes().hex()
        stamp = event.ts.isoformat()
        with self.transaction() as db:
            existing = db.execute("SELECT alert FROM v5_members WHERE event=?", (event.id,)).fetchone()
            if existing:
                return existing["alert"]
            db.execute("""INSERT INTO v5_groups VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                        ON CONFLICT(id) DO UPDATE SET count=count+1, severity=max(severity, excluded.severity),
                        first=min(first, excluded.first), latest=max(latest, excluded.latest)""",
                       (identifier, source, event.type, window, SEVERITIES.index(event.severity), stamp, stamp, event.id))
            db.execute("INSERT INTO v5_members VALUES (?, ?)", (event.id, identifier))
            for channel in dict.fromkeys(self.route(event.severity)):
                state = "visible" if channel == "dashboard" else "queued"
                if channel not in self.enabled:
                    state = "unavailable"
                if state == "queued" and db.execute(
                    "SELECT count(*) FROM v5_delivery WHERE channel=? AND state IN ('queued', 'sending', 'deferred')",
                    (channel,)
                ).fetchone()[0] >= self.config.capacity:
                    state = "suppressed"
                db.execute("""INSERT OR IGNORE INTO v5_delivery
                           (alert, channel, state, t_detect, t_enqueued, due) VALUES (?, ?, ?, ?, ?, ?)""",
                           (identifier, channel, state, detected, now, now + self.config.digest_seconds))
        return identifier

    def campaign(self, incident, evidence_id):
        """Apply one campaign revision through the existing alert queue."""
        now = time()
        severity = SEVERITIES.index(incident.severity)
        with self.transaction() as db:
            prior = db.execute("SELECT revision,peak FROM v7_campaign_thread WHERE alert=?", (incident.id,)).fetchone()
            if prior is not None and incident.revision <= prior["revision"]:
                return incident.id
            source = EventEntity(kind="address", value=incident.wallet).model_dump_json()
            db.execute("""INSERT INTO v5_groups VALUES (?,?,?,?,?,?,?,?,?)
                          ON CONFLICT(id) DO UPDATE SET severity=excluded.severity,
                          first=excluded.first, latest=excluded.latest, count=excluded.count, sample=excluded.sample""",
                       (incident.id, source, "v7_wallet_sequence", 0, severity, incident.first.isoformat(),
                        incident.latest.isoformat(), len(incident.constituent_ids), evidence_id))
            peak = prior["peak"] if prior else -1
            db.execute("""INSERT INTO v7_campaign_thread VALUES (?,?,?,?)
                          ON CONFLICT(alert) DO UPDATE SET revision=excluded.revision, status=excluded.status,
                          peak=excluded.peak""",
                       (incident.id, incident.revision, incident.status, max(severity, peak)))
            if severity > peak and incident.status in ("partial", "complete"):
                for channel in dict.fromkeys(self.route(incident.severity)):
                    state = "visible" if channel == "dashboard" else "queued"
                    if channel not in self.enabled:
                        state = "unavailable"
                    elif state == "queued" and db.execute("""SELECT count(*) FROM v5_delivery WHERE channel=?
                            AND alert!=? AND state IN ('queued','sending','deferred')""",
                                                          (channel, incident.id)).fetchone()[0] >= self.config.capacity:
                        state = "suppressed"
                    db.execute("""INSERT INTO v5_delivery (alert,channel,state,t_detect,t_enqueued,due) VALUES (?,?,?,?,?,?)
                                  ON CONFLICT(alert,channel) DO UPDATE SET state=excluded.state,t_detect=excluded.t_detect,
                                  attempts=0,t_enqueued=excluded.t_enqueued,due=excluded.due,t_started=NULL,
                                  t_send_ack=NULL,failure=NULL""",
                               (incident.id, channel, state, now, now, now + self.config.digest_seconds))
        return incident.id

    def snapshot(self, limit=30):
        with self.transaction(write=False) as db:
            groups = db.execute("""SELECT g.*,c.status AS campaign_status FROM v5_groups g
                                   LEFT JOIN v7_campaign_thread c ON g.id=c.alert
                                   ORDER BY latest DESC, id LIMIT ?""", (limit,)).fetchall()
            result = []
            for row in groups:
                channels = db.execute("SELECT channel, state FROM v5_delivery WHERE alert=?", (row["id"],))
                result.append(AlertEvent(id=row["id"], source=EventEntity.model_validate_json(row["source"]),
                                         detection_type=row["type"], severity=SEVERITIES[row["severity"]],
                                         window=row["window"], first_detection=row["first"],
                                         latest_detection=row["latest"], count=row["count"],
                                         evidence_sample=row["sample"], channels=dict(channels),
                                         campaign_status=row["campaign_status"]))
            return result

    def claim(self, channel, now, limit):
        with self.transaction() as db:
            rows = db.execute("""SELECT d.*, g.severity, g.count FROM v5_delivery d
                              JOIN v5_groups g ON g.id=d.alert
                              WHERE channel=? AND (state IN ('queued','deferred') OR
                              (state='sending' AND t_started<?)) AND due<=?
                              ORDER BY g.severity DESC, due, alert LIMIT ?""",
                              (channel, now - self.config.timeout_seconds * 3, now, limit)).fetchall()
            db.executemany("""UPDATE v5_delivery SET state='sending', t_started=?
                           WHERE alert=? AND channel=?""", [(now, row["alert"], channel) for row in rows])
            return rows

    def settle(self, channel, rows, started, state, now, failure=None):
        with self.transaction() as db:
            for row in rows:
                attempts = row["attempts"] + (state != "deferred")
                final = state
                if state == "queued" and attempts > self.config.retry_limit:
                    final = "dead_letter"
                due = now + (self.config.backoff_seconds * 2 ** max(0, attempts - 1) if final == "queued" else 0)
                db.execute("""UPDATE v5_delivery SET state=?, attempts=?, due=?, t_send_ack=?, failure=?
                              WHERE alert=? AND channel=? AND state='sending' AND t_started=?""",
                           (final, attempts, due, now if final == "sent" else None, failure,
                            row["alert"], channel, started))

    def metrics(self):
        with self.transaction(write=False) as db:
            return {(row[0], row[1]): row[2] for row in db.execute(
                "SELECT channel,state,count(*) FROM v5_delivery GROUP BY channel,state")}

    def delivery_health(self, channel):
        with self.transaction(write=False) as db:
            pending, oldest, dropped = db.execute("""
                SELECT count(CASE WHEN state IN ('queued','deferred','sending') THEN 1 END),
                       min(CASE WHEN state IN ('queued','deferred','sending') THEN t_enqueued END),
                       count(CASE WHEN state='suppressed' THEN 1 END)
                FROM v5_delivery WHERE channel=?
            """, (channel,)).fetchone()
        return pending, oldest, dropped


class DeliveryFailure(Exception):
    def __init__(self, code, *, permanent=False):
        self.code, self.permanent = code, permanent


class DeliveryWorkers:
    def __init__(self, store, providers):
        self.store, self.providers = store, providers
        self.config = store.config
        self.sent_at = deque()
        self.successes = {channel: 0 for channel in providers}
        self.failures = {channel: 0 for channel in providers}
        self.duration_seconds = {}
        self.health_enabled = False
        self.health_samples = {}
        self.unavailable = {}

    def reserve(self):
        now = monotonic()
        while self.sent_at and self.sent_at[0] <= now - self.config.rate_seconds:
            self.sent_at.popleft()
        if len(self.sent_at) >= self.config.rate:
            return False
        self.sent_at.append(now)
        return True

    async def step(self, channel):
        started = time()
        if self.health_enabled:
            self.health_samples[channel] = await asyncio.to_thread(self.store.delivery_health, channel)
        limit = self.config.digest_size if self.config.digest_seconds else 1
        rows = await asyncio.to_thread(self.store.claim, channel, started, limit)
        if not rows:
            return False
        if not self.reserve():
            await asyncio.to_thread(self.store.settle, channel, rows, started, "deferred", time())
            return False
        attempt_start = monotonic()
        try:
            message = json.dumps([{"alert": row["alert"], "severity": SEVERITIES[row["severity"]],
                                   "count": row["count"]} for row in rows], separators=(",", ":"))
            await asyncio.wait_for(self.providers[channel](message), self.config.timeout_seconds)
            state, failure = "sent", None
        except DeliveryFailure as exc:
            state, failure = ("dead_letter" if exc.permanent else "queued"), exc.code
        except TimeoutError:
            state, failure = "queued", "delivery_timeout"
        except Exception:
            state, failure = "queued", "provider_unavailable"
        counters = self.successes if state == "sent" else self.failures
        self.unavailable[channel] = state != "sent"
        counters[channel] = counters.get(channel, 0) + 1
        self.duration_seconds[channel] = self.duration_seconds.get(channel, 0) + monotonic() - attempt_start
        await asyncio.to_thread(self.store.settle, channel, rows, started, state, time(), failure)
        return True

    async def run(self, channel):
        while True:
            if not await self.step(channel):
                await asyncio.sleep(0.25)
