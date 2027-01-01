"""Durable V8 recovery decisions. The companion registry has no sender here."""

import asyncio
import json
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from time import time_ns
from typing import Awaitable, Callable

from cf_v2.canonical import canonical_bytes
from cf_v2.flags import Switch
from cf_v2.hash_provider import HashProvider
from cf_v2.recovery_evidence import Observation, Recurrence, Remediation, Target, evaluate_observation
from cf_v2.recovery_migration import initialize_confirmation

SLOTS = ((0, 15_000), (30_000, 45_000), (60_000, 75_000))
ADMISSION_MS = 10_000
POLL_MS = 2_000
LEASE_MS = 10_000
ACQUISITION_MS = 3_000
RETRY_MS = (1_000, 2_000)
POLICY = "v8.recovery.v1"
SCHEMA = (
    """CREATE TABLE IF NOT EXISTS v8_recovery_meta (
        singleton INTEGER PRIMARY KEY CHECK (singleton=1), algorithm TEXT NOT NULL, last_ms INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS v8_recovery_attempt (
        id TEXT PRIMARY KEY, scope TEXT NOT NULL, incident TEXT NOT NULL, action TEXT NOT NULL,
        t0 INTEGER NOT NULL, admission BLOB NOT NULL, provenance INTEGER,
        state TEXT NOT NULL CHECK(state IN ('scheduled','checking','terminal','unresolved')),
        outcome TEXT CHECK(outcome IN ('fully_recovered','still_at_risk','escalated')),
        finalized_ms INTEGER, reason TEXT, UNIQUE(scope,incident,action),
        CHECK ((state='terminal')=(outcome IS NOT NULL))
    )""",
    """CREATE TABLE IF NOT EXISTS v8_recovery_slot (
        attempt TEXT NOT NULL REFERENCES v8_recovery_attempt(id), number INTEGER NOT NULL CHECK(number BETWEEN 0 AND 2),
        opens_ms INTEGER NOT NULL, closes_ms INTEGER NOT NULL, due_ms INTEGER NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('scheduled','claimed','staged','pass','fail','unavailable')),
        acquisitions INTEGER NOT NULL DEFAULT 0 CHECK(acquisitions BETWEEN 0 AND 3),
        claim_ms INTEGER, lease_ms INTEGER, decision TEXT CHECK(decision IN ('pass','fail')),
        observation BLOB, observed_commit_ms INTEGER, reason TEXT, PRIMARY KEY(attempt,number)
    )""",
    """CREATE TABLE IF NOT EXISTS v8_recovery_support (
        attempt TEXT NOT NULL, number INTEGER NOT NULL, evidence TEXT NOT NULL,
        PRIMARY KEY(attempt,evidence), FOREIGN KEY(attempt,number) REFERENCES v8_recovery_slot(attempt,number)
    )""",
    """CREATE TABLE IF NOT EXISTS v8_recovery_audit (
        sequence INTEGER PRIMARY KEY, attempt TEXT NOT NULL REFERENCES v8_recovery_attempt(id),
        number INTEGER, stamp_ms INTEGER NOT NULL, from_state TEXT, to_state TEXT NOT NULL,
        reason TEXT NOT NULL, fence INTEGER, evidence TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS v8_recovery_candidate (
        attempt TEXT PRIMARY KEY REFERENCES v8_recovery_attempt(id), evidence TEXT NOT NULL, payload BLOB NOT NULL,
        durable_ms INTEGER, blocked TEXT, CHECK (durable_ms IS NULL OR blocked IS NULL)
    )""",
    """CREATE TABLE IF NOT EXISTS v8_recovery_recurrence (
        incident TEXT PRIMARY KEY, scope TEXT NOT NULL, previous TEXT NOT NULL, origin TEXT NOT NULL,
        attempt TEXT NOT NULL REFERENCES v8_recovery_attempt(id), observed_ms INTEGER NOT NULL, evidence BLOB NOT NULL,
        UNIQUE(scope,previous,origin)
    )""",
    """CREATE INDEX IF NOT EXISTS v8_recovery_due ON v8_recovery_attempt(state,t0,id)""",
)


@dataclass(frozen=True, slots=True)
class Claim:
    attempt: str
    target: Target
    slot: int
    fence: int
    opens_ms: int
    closes_ms: int
    acquisition_deadline_ms: int


def _clock_ms():
    return time_ns() // 1_000_000


class _LegacyReader:
    """Expose only the two read calls used by the frozen verifier's lookup."""

    def __init__(self, client):
        self.get_entry_count = client.get_entry_count
        self.get_entry = client.get_entry


class EnhancedRecoveryVerifier:
    def __init__(self, path, provider, authority, *, clock_ms=_clock_ms, legacy_reader=None):
        self.path = Path(path).resolve()
        if self.path.suffix != ".sqlite3":
            raise ValueError("Recovery requires a dedicated SQLite database")
        self.provider, self.authority, self.clock_ms = provider, authority, clock_ms
        self.legacy = _LegacyReader(legacy_reader) if legacy_reader is not None else None
        with self._write() as db:
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            if tables and "v8_recovery_meta" not in tables:
                raise ValueError("Recovery cannot use another application's storage")
            for statement in SCHEMA:
                db.execute(statement)
            initialize_confirmation(db)
            db.execute("INSERT OR IGNORE INTO v8_recovery_meta VALUES (1,?,0)", (provider.algorithm.value,))
            if db.execute("SELECT algorithm FROM v8_recovery_meta").fetchone()[0] != provider.algorithm.value:
                raise ValueError("Recovery identity algorithm differs from the durable store")

    @classmethod
    def from_flags(cls, flags, path, authority, **options):
        if flags.multicheck_verify != Switch.ON:
            return None
        return cls(path, HashProvider.from_flags(flags), authority, **options)

    @contextmanager
    def _write(self):
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db

    @contextmanager
    def _read(self):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            yield db

    def _tag(self, value):
        digest, _ = self.provider.evidence(value)
        return f"{digest.algorithm.value}:{digest.hex}"

    def identity(self, target):
        return self._tag([POLICY, "identity", target.scope, target.incident, target.action])

    @staticmethod
    def _audit(db, attempt, now, old, new, reason, slot=None, fence=None, evidence=None):
        db.execute("INSERT INTO v8_recovery_audit(attempt,number,stamp_ms,from_state,to_state,reason,fence,evidence) "
                   "VALUES (?,?,?,?,?,?,?,?)", (attempt, slot, now, old, new, reason, fence, evidence))

    def _now(self, db):
        now = self.clock_ms()
        last = db.execute("SELECT last_ms FROM v8_recovery_meta").fetchone()[0]
        if type(now) is not int or not last <= now <= 253402300714999:
            rows = db.execute("SELECT id,state FROM v8_recovery_attempt WHERE state IN ('scheduled','checking')").fetchall()
            for row in rows:
                self._unresolved(db, row["id"], row["state"], last, "untrusted_clock")
            return None
        db.execute("UPDATE v8_recovery_meta SET last_ms=?", (now,))
        return now

    def admit(self, remediation):
        target = remediation.target
        attempt = self.identity(target)
        raw = canonical_bytes(remediation.model_dump(mode="json"))
        with self._read() as db:
            prior = db.execute("SELECT admission FROM v8_recovery_attempt WHERE id=?", (attempt,)).fetchone()
        if prior is not None and prior[0] == raw:
            return attempt
        now = self.clock_ms()
        if type(now) is not int or not self.authority.verify(remediation, "remediation", target.scope, target.destination, now):
            raise ValueError("Unauthorized remediation record")
        provenance = None
        if prior is None and remediation.v1_event_hash is not None and self.legacy is not None:
            from chainforensics.recovery.verifier import find_event_index

            try:
                provenance = find_event_index(self.legacy, remediation.v1_event_hash)
            except Exception:
                provenance = None
        with self._write() as db:
            now = self._now(db)
            if now is None:
                return None
            existing = db.execute("SELECT admission,state FROM v8_recovery_attempt WHERE id=?", (attempt,)).fetchone()
            if existing is not None:
                if existing["admission"] != raw:
                    self._audit(db, attempt, now, existing["state"], existing["state"], "conflicting_admission")
                    return None
                return attempt
            mode = db.execute("SELECT mode FROM v8_confirmation_config").fetchone()
            if mode is not None and mode[0] == "drain":
                return None
            if not self.authority.verify(remediation, "remediation", target.scope, target.destination, now):
                return None
            t0 = remediation.observed_ms
            db.execute("INSERT INTO v8_recovery_attempt(id,scope,incident,action,t0,admission,provenance,state) "
                       "VALUES (?,?,?,?,?,?,?,'scheduled')", (attempt, target.scope, target.incident, target.action,
                                                              t0, raw, provenance))
            db.executemany("INSERT INTO v8_recovery_slot(attempt,number,opens_ms,closes_ms,due_ms,status) "
                           "VALUES (?,?,?,?,?,'scheduled')", [(attempt, n, t0 + start, t0 + end, t0 + start + 5_000)
                                                             for n, (start, end) in enumerate(SLOTS)])
            self._audit(db, attempt, now, None, "scheduled", "admitted")
            if now > t0 + ADMISSION_MS:
                self._unresolved(db, attempt, "scheduled", now, "admission_expired")
            elif remediation.v1_event_hash is not None and provenance is None:
                self._unresolved(db, attempt, "scheduled", now, "legacy_provenance_unavailable")
        return attempt

    def _unresolved(self, db, attempt, state, now, reason):
        rows = db.execute("SELECT number,status,acquisitions FROM v8_recovery_slot WHERE attempt=? "
                          "AND status IN ('scheduled','claimed','staged') ORDER BY number", (attempt,)).fetchall()
        for row in rows:
            self._audit(db, attempt, now, row["status"], "unavailable", reason, row["number"], row["acquisitions"])
        db.execute("UPDATE v8_recovery_slot SET status='unavailable',reason=? WHERE attempt=? "
                   "AND status IN ('scheduled','claimed','staged')", (reason, attempt))
        db.execute("UPDATE v8_recovery_attempt SET state='unresolved',reason=? WHERE id=?", (reason, attempt))
        self._audit(db, attempt, now, state, "unresolved", reason)

    def _retry(self, db, attempt, state, slot, now, reason, evidence=None):
        acquired = slot["acquisitions"]
        due = now + RETRY_MS[acquired - 1] if acquired <= len(RETRY_MS) else slot["closes_ms"]
        if due + ACQUISITION_MS >= slot["closes_ms"]:
            if evidence:
                self._audit(db, attempt, now, "claimed", "claimed", reason, slot["number"], acquired, evidence)
            self._unresolved(db, attempt, state, now, reason)
            return
        db.execute("UPDATE v8_recovery_slot SET status='scheduled',due_ms=?,reason=? WHERE attempt=? AND number=?",
                   (due, reason, attempt, slot["number"]))
        self._audit(db, attempt, now, "claimed", "scheduled", reason, slot["number"], acquired, evidence)

    @staticmethod
    def _next_slot(db, attempt):
        return db.execute("SELECT * FROM v8_recovery_slot WHERE attempt=? AND status NOT IN ('pass','fail') "
                          "ORDER BY number LIMIT 1", (attempt,)).fetchone()

    def claim(self):
        self._seal_candidates()
        with self._write() as db:
            now = self._now(db)
            if now is None:
                return None
            active = db.execute("SELECT * FROM v8_recovery_attempt WHERE state IN ('scheduled','checking') "
                                "ORDER BY t0,id").fetchall()
            for item in active:
                attempt, state = item["id"], item["state"]
                slot = self._next_slot(db, attempt)
                if slot["status"] == "staged":
                    self._acknowledge(db, item, slot, now)
                    continue
                if slot["status"] == "claimed":
                    if now >= slot["lease_ms"]:
                        self._retry(db, attempt, state, slot, now, "lease_expired")
                    elif now >= slot["closes_ms"]:
                        self._unresolved(db, attempt, state, now, "slot_expired")
                    continue
                if now + ACQUISITION_MS >= slot["closes_ms"]:
                    self._unresolved(db, attempt, state, now, "insufficient_slot_budget")
                    continue
                if now < slot["due_ms"]:
                    continue
                number, fence = slot["number"], slot["acquisitions"] + 1
                db.execute("UPDATE v8_recovery_slot SET status='claimed',acquisitions=?,claim_ms=?,lease_ms=? "
                           "WHERE attempt=? AND number=?", (fence, now, now + LEASE_MS, attempt, number))
                self._audit(db, attempt, now, "scheduled", "claimed", "acquisition_started", number, fence)
                if state == "scheduled":
                    db.execute("UPDATE v8_recovery_attempt SET state='checking' WHERE id=?", (attempt,))
                    self._audit(db, attempt, now, state, "checking", "first_claim")
                target = Remediation.model_validate_json(item["admission"]).target
                return Claim(attempt, target, number, fence, slot["opens_ms"], slot["closes_ms"], now + ACQUISITION_MS)
        return None

    def complete(self, claim, observation=None, *, timed_out=False):
        with self._write() as db:
            now = self._now(db)
            if now is None:
                return False
            item = db.execute("SELECT * FROM v8_recovery_attempt WHERE id=? AND state='checking'",
                              (claim.attempt,)).fetchone()
            slot = self._next_slot(db, claim.attempt) if item else None
            if (slot is None or slot["number"] != claim.slot or slot["status"] != "claimed"
                    or slot["acquisitions"] != claim.fence or now >= slot["lease_ms"]):
                return False
            if timed_out or now > slot["claim_ms"] + ACQUISITION_MS:
                self._retry(db, claim.attempt, item["state"], slot, now, "acquisition_timeout")
                return False
            admission = Remediation.model_validate_json(item["admission"])
            decision, reason = evaluate_observation(admission, claim.slot, slot["opens_ms"], slot["closes_ms"],
                                                    now, observation, self.authority,
                                                    fresh_from=slot["claim_ms"] - POLL_MS)
            if decision is not None:
                support = tuple(record.evidence for record in (observation.sensor, observation.mitigation, observation.health))
                if any(db.execute("SELECT 1 FROM v8_recovery_support WHERE attempt=? AND evidence=?",
                                  (claim.attempt, evidence)).fetchone() for evidence in support):
                    decision, reason = None, "duplicate_observation"
            if decision is None:
                supplied = self._tag([POLICY, "rejected_observation", observation.model_dump(mode="json")]) if observation else None
                self._retry(db, claim.attempt, item["state"], slot, now, reason, supplied)
                return False
            db.executemany("INSERT INTO v8_recovery_support VALUES (?,?,?)",
                           [(claim.attempt, claim.slot, evidence) for evidence in support])
            db.execute("UPDATE v8_recovery_slot SET status='staged',decision=?,observation=?,reason=? "
                       "WHERE attempt=? AND number=?", (decision, canonical_bytes(observation.model_dump(mode="json")),
                                                       reason, claim.attempt, claim.slot))
            self._audit(db, claim.attempt, now, "claimed", "staged", reason, claim.slot, claim.fence)
        # A separate transaction observes that the decision and signed evidence were durable in time.
        with self._write() as db:
            now = self._now(db)
            if now is None:
                return False
            item = db.execute("SELECT * FROM v8_recovery_attempt WHERE id=? AND state='checking'",
                              (claim.attempt,)).fetchone()
            slot = self._next_slot(db, claim.attempt) if item else None
            if slot is not None and slot["status"] == "staged" and slot["number"] == claim.slot:
                completed = self._acknowledge(db, item, slot, now)
            else:
                confirmed = db.execute("SELECT status FROM v8_recovery_slot WHERE attempt=? AND number=?",
                                       (claim.attempt, claim.slot)).fetchone()
                completed = confirmed is not None and confirmed[0] in ("pass", "fail")
        if completed and claim.slot == 2:
            self._seal_candidates()
        return completed

    def _acknowledge(self, db, item, slot, now):
        attempt, number, decision = item["id"], slot["number"], slot["decision"]
        if now > slot["closes_ms"] or now >= slot["lease_ms"]:
            self._unresolved(db, attempt, item["state"], now, "durable_observation_deadline_missed")
            return False
        admission = Remediation.model_validate_json(item["admission"])
        observation = Observation.model_validate_json(slot["observation"])
        target = admission.target
        decision_now, _ = evaluate_observation(admission, number, slot["opens_ms"], slot["closes_ms"], now,
                                                observation, self.authority)
        if decision_now != decision or not self.authority.verify(admission, "remediation", target.scope,
                                                                 target.destination, now):
            self._unresolved(db, attempt, item["state"], now, "authorization_or_observation_changed")
            return False
        db.execute("UPDATE v8_recovery_slot SET status=?,observed_commit_ms=? WHERE attempt=? AND number=?",
                   (decision, now, attempt, number))
        self._audit(db, attempt, now, "staged", decision, slot["reason"], number, slot["acquisitions"])
        if number == 2:
            self._finalize(db, item, now)
        return True

    def _finalize(self, db, item, now):
        attempt = item["id"]
        slots = db.execute("SELECT * FROM v8_recovery_slot WHERE attempt=? ORDER BY number", (attempt,)).fetchall()
        results = tuple(row["status"] for row in slots)
        if len(results) != 3 or set(results) - {"pass", "fail"}:
            raise ValueError("Recovery finalization requires three complete checks")
        outcome = ("fully_recovered" if results == ("pass",) * 3 else
                   "escalated" if results == ("fail",) * 3 else "still_at_risk")
        db.execute("UPDATE v8_recovery_attempt SET state='terminal',outcome=?,finalized_ms=? WHERE id=?",
                   (outcome, now, attempt))
        self._audit(db, attempt, now, "checking", "terminal", outcome)
        if outcome == "fully_recovered":
            evidence = {"policy": POLICY, "schema_version": 1, "attempt": attempt, "incident": item["incident"],
                        "authorization": json.loads(item["admission"]), "provenance": item["provenance"],
                        "outcome": outcome, "finalized_ms": now, "checks": [
                            {"slot": row["number"], "outcome": row["status"], "opens_ms": row["opens_ms"],
                             "closes_ms": row["closes_ms"], "durable_by_ms": row["observed_commit_ms"],
                             "observation": json.loads(row["observation"])} for row in slots]}
            db.execute("INSERT INTO v8_recovery_candidate(attempt,evidence,payload) VALUES (?,?,?)",
                       (attempt, self._tag([POLICY, "confirmation_evidence", evidence]), canonical_bytes(evidence)))

    def _seal_candidates(self):
        with self._read() as db:
            pending = db.execute("SELECT 1 FROM v8_recovery_candidate WHERE durable_ms IS NULL AND blocked IS NULL "
                                 "LIMIT 1").fetchone()
        if pending is None:
            return
        with self._write() as db:
            now = self._now(db)
            rows = db.execute("SELECT attempt,t0 FROM v8_recovery_candidate c JOIN v8_recovery_attempt a "
                              "ON c.attempt=a.id WHERE c.durable_ms IS NULL AND c.blocked IS NULL ORDER BY attempt").fetchall()
            for attempt, t0 in rows:
                if now is None or now > t0 + SLOTS[-1][1]:
                    reason = "terminal_commit_timing_unproven"
                    stamp = db.execute("SELECT last_ms FROM v8_recovery_meta").fetchone()[0] if now is None else now
                    db.execute("UPDATE v8_recovery_candidate SET blocked=? WHERE attempt=?", (reason, attempt))
                    self._audit(db, attempt, stamp, "terminal", "terminal", reason)
                else:
                    db.execute("UPDATE v8_recovery_candidate SET durable_ms=? WHERE attempt=?", (now, attempt))
                    self._audit(db, attempt, now, "terminal", "terminal", "terminal_commit_observed")

    def link_recurrence(self, event: Recurrence):
        target = event.target
        attempt = self.identity(target)
        with self._write() as db:
            now = self._now(db)
            if now is None or not self.authority.verify(event, "recurrence", target.scope, target.destination, now):
                return None
            item = db.execute("SELECT * FROM v8_recovery_attempt WHERE id=? AND outcome='fully_recovered'",
                              (attempt,)).fetchone()
            if (item is None or event.observed_ms <= item["finalized_ms"]
                    or Remediation.model_validate_json(item["admission"]).target != target):
                return None
            linked = self._tag([POLICY, "recurrence", target.scope, target.incident, event.origin])
            result = db.execute("INSERT OR IGNORE INTO v8_recovery_recurrence VALUES (?,?,?,?,?,?,?)",
                                (linked, target.scope, target.incident, event.origin, attempt, event.observed_ms,
                                 canonical_bytes(event.model_dump(mode="json"))))
            if result.rowcount:
                self._audit(db, attempt, now, "terminal", "terminal", "linked_recurrence")
            return linked

    def get(self, attempt):
        with self._read() as db:
            row = db.execute("SELECT id,incident,state,outcome,reason,finalized_ms FROM v8_recovery_attempt WHERE id=?",
                             (attempt,)).fetchone()
            if row is None:
                return None
            slots = db.execute("SELECT number,status,opens_ms,closes_ms,acquisitions,reason,observed_commit_ms "
                               "FROM v8_recovery_slot WHERE attempt=? ORDER BY number", (attempt,)).fetchall()
            links = db.execute("SELECT incident FROM v8_recovery_recurrence WHERE attempt=? ORDER BY incident",
                               (attempt,)).fetchall()
            candidate = db.execute("SELECT evidence,durable_ms,blocked FROM v8_recovery_candidate WHERE attempt=?",
                                   (attempt,)).fetchone()
        reason = candidate["blocked"] if candidate else row["reason"]
        operational = "unresolved" if reason else ("pending_commit_witness" if candidate and candidate["durable_ms"] is None
                                                   else row["state"])
        return dict(row) | {"checks": [dict(slot) for slot in slots], "linked_incidents": [link[0] for link in links],
                            "operational_status": operational, "operational_reason": reason,
                            "confirmation_candidate": candidate["evidence"] if candidate and
                            candidate["durable_ms"] is not None and not links else None}

    async def run_once(self, source: Callable[[Claim], Awaitable[Observation | None]]):
        claim = await asyncio.to_thread(self.claim)
        if claim is None:
            return False
        return await self._acquire(claim, source)

    async def _acquire(self, claim, source):
        try:
            remaining = max(0, claim.acquisition_deadline_ms - self.clock_ms()) / 1_000
            async with asyncio.timeout(min(remaining, ACQUISITION_MS / 1_000)):
                observation = await source(claim)
        except TimeoutError:
            return await asyncio.to_thread(self.complete, claim, timed_out=True)
        except (OSError, ValueError):
            observation = None
        return await asyncio.to_thread(self.complete, claim, observation)

    async def run(self, source, *, workers=8):
        if type(workers) is not int or not 1 <= workers <= 32:
            raise ValueError("Invalid recovery worker capacity")
        active = set()
        try:
            while True:
                done = {task for task in active if task.done()}
                active.difference_update(done)
                for task in done:
                    task.result()
                for _ in range(workers - len(active)):
                    claim = await asyncio.to_thread(self.claim)
                    if claim is None:
                        break
                    active.add(asyncio.create_task(self._acquire(claim, source)))
                await asyncio.sleep(POLL_MS / 1_000)
        finally:
            for task in active:
                task.cancel()
            await asyncio.gather(*active, return_exceptions=True)
