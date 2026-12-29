"""Evidence-position reader and deterministic V7 campaign revisions."""

import asyncio
import json
import logging
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from decimal import ROUND_HALF_EVEN, Decimal
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, ValidationError, model_validator

from cf_v2.canonical import parse_json
from cf_v2.hash_provider import HashProvider
from cf_v2.security_event import EventEntity, EventModel, Layer, Reference, SecurityEvent, Timestamp

LOG = logging.getLogger(__name__)
RULE = "v7.wallet_sequence"
STAGES = {
    ("flow", "PortScan"): "recon",
    ("rpc", "rpc_port_probe"): "recon",
    ("rpc", "rpc_privileged_namespace"): "access",
    ("rpc", "rpc_repeated_auth_failure"): "access",
    ("wallet", "wallet_unexpected_operator_tx_possible_key_compromise"): "execution",
    ("wallet", "wallet_unexpected_balance_drop"): "impact",
}
StageName = Literal["recon", "access", "execution", "impact"]
Chain = Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]*:0x[a-f0-9]{64}$")]
Address = Annotated[str, StringConstraints(pattern=r"^0x[a-f0-9]{40}$")]
Weight = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
SCHEMA = """
CREATE TABLE IF NOT EXISTS campaign_config (digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS campaign_cursor (height INTEGER NOT NULL, started TEXT);
CREATE TABLE IF NOT EXISTS campaign_metrics (reason TEXT PRIMARY KEY, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS campaign_input (
    id TEXT NOT NULL, scope TEXT NOT NULL, stage TEXT NOT NULL, stamp TEXT NOT NULL,
    payload TEXT NOT NULL, invalid INTEGER NOT NULL DEFAULT 0, campaign TEXT,
    PRIMARY KEY(id,scope)
);
CREATE INDEX IF NOT EXISTS campaign_input_scope ON campaign_input(scope,stamp,id);
CREATE TABLE IF NOT EXISTS campaign_unlinked (
    id TEXT PRIMARY KEY, position INTEGER NOT NULL, raw BLOB NOT NULL, algorithm TEXT NOT NULL,
    digest TEXT NOT NULL, accepted TEXT NOT NULL, stamp TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS campaign_scope (scope TEXT PRIMARY KEY, newest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS campaign_revoked (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS campaign_state (
    id TEXT PRIMARY KEY, scope TEXT NOT NULL, deadline TEXT NOT NULL, expire TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS campaign_state_scope ON campaign_state(scope);
CREATE TABLE IF NOT EXISTS campaign_revision (
    id TEXT PRIMARY KEY, payload TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0, expiry TEXT NOT NULL
);
"""


class ScopeLink(EventModel):
    """An operator allowlisted journal attestation, within its explicit validity."""

    scope: Reference
    chain: Chain
    wallet: Address
    method: Literal["observed_request", "authenticated_principal", "operator_registration"]
    event_id: Reference | None = None
    entity: EventEntity | None = None
    valid_from: Timestamp
    valid_until: Timestamp
    issuer: Reference
    support: Reference

    @model_validator(mode="after")
    def validate_link(self):
        wallet_registration = self.method == "operator_registration"
        if self.valid_until <= self.valid_from or self.valid_until - self.valid_from > timedelta(days=30):
            raise ValueError("Invalid relationship validity")
        if wallet_registration != (self.event_id is None and self.entity is None):
            raise ValueError("A request link requires an explicit observation and entity")
        if not wallet_registration:
            if not self.event_id or self.entity is None or self.entity.value == "redacted":
                raise ValueError("Missing observation identity")
            if self.entity.kind == "ip" and self.valid_until - self.valid_from > timedelta(seconds=60):
                raise ValueError("An IP relationship must be request scoped")
            if self.method == "authenticated_principal" and self.entity.kind != "client_id":
                raise ValueError("Principal references must be typed client identifiers")
        return self

    @property
    def weight(self):
        return {"operator_registration": 0.90, "authenticated_principal": 0.95,
                "observed_request": 0.80 if self.entity and self.entity.kind == "ip" else 0.90}[self.method]

    @property
    def key(self):
        return identity("scope", self.scope, self.chain, self.wallet)


class CorrelationConfig(EventModel):
    issuers: frozenset[Reference] = frozenset()
    attestations: frozenset[Reference] = frozenset()
    revocations: frozenset[Reference] = frozenset()
    window_seconds: Annotated[int, Field(ge=60, le=3600)] = 600
    late_seconds: Annotated[int, Field(ge=0, le=600)] = 120
    retention_days: Annotated[int, Field(ge=1, le=30)] = 30
    start_position: Annotated[int, Field(ge=0)] = 0
    event_limit: Annotated[int, Field(ge=4, le=50000)] = 50000
    group_limit: Annotated[int, Field(ge=1, le=4096)] = 4096

    @model_validator(mode="after")
    def validate_authorities(self):
        if len(self.attestations | self.revocations) > 50000 or len(self.issuers) > 256:
            raise ValueError("Correlation registry capacity exceeded")
        return self


class NormalizedEvent(EventModel):
    schema_version: Literal[1] = 1
    source_version: Literal[0, 1]
    original_id: Reference
    layer: Layer
    event_type: str
    event_time: Timestamp
    observation_time: Timestamp | None = None
    accepted_time: Timestamp
    severity: Reference
    confidence: Weight
    entity: EventEntity
    evidence_position: int
    evidence_digest: Reference
    chain: Reference | None = None
    block_hash: Reference | None = None
    transaction: Reference | None = None


class Projection(NormalizedEvent):
    relationship: Reference
    support: Reference
    relationship_confidence: Weight
    chain: Chain


class CampaignIncident(EventModel):
    schema_version: Literal[1] = 1
    kind: Literal["campaign_alert"] = "campaign_alert"
    id: Reference
    rule: Literal["v7.wallet_sequence"] = RULE
    rule_version: Literal[1] = 1
    revision: Annotated[int, Field(ge=1)]
    scope: Reference
    chain: Chain
    wallet: Address
    constituent_ids: tuple[Reference, ...]
    stages: tuple[StageName, ...]
    observations: tuple[Projection, ...]
    confidence: Weight
    severity: Literal["high", "critical"]
    first: Timestamp
    latest: Timestamp
    status: Literal["partial", "complete", "closed", "retracted"]
    classification: Literal["inferred"] = "inferred"
    explanation: str

    @property
    def revision_id(self):
        return identity("campaign_revision", self.id, self.revision)


def identity(kind, *parts):
    digest, _ = HashProvider().evidence(["v7", kind, *parts])
    return "v7-" + digest.hex


def parse_as(model, payload):
    return model.model_validate_json(json.dumps(payload, default=float, allow_nan=False))


def utc(ns):
    seconds, remainder = divmod(ns, 10**9)
    return datetime.fromtimestamp(seconds, timezone.utc) + timedelta(microseconds=remainder // 1000)


def evidence_uri(path):
    return Path(path).resolve().as_uri() + "?mode=ro"


def evidence_page(path, cursor, limit):
    with closing(sqlite3.connect(path, uri=True, timeout=1)) as db:
        return db.execute("""SELECT e.position,e.evidence,h.algorithm,e.digest,l.accepted_ns FROM v2_chain_events e
                             CROSS JOIN v2_chain_head h
                             JOIN v2_logging_events l USING(position) WHERE e.position>? ORDER BY e.position LIMIT ?""",
                          (cursor, limit)).fetchall()


def confidence(stages):
    values = [value for item in stages for value in (item.confidence, item.relationship_confidence)]
    discount = Decimal("1") if len(stages) == 4 else Decimal(".90")
    return float((Decimal(str(min(values))) * discount).quantize(Decimal(".0001"), rounding=ROUND_HALF_EVEN))


class CapacityError(RuntimeError):
    pass


class Correlation:
    def __init__(self, state_path, evidence_path, config):
        if Path(state_path).resolve() == Path(evidence_path).resolve():
            raise ValueError("Correlation requires its own database")
        self.path = state_path
        self.source = evidence_uri(evidence_path)
        self.config = config
        policy = identity("policy", config.model_dump(mode="json") | {
            "issuers": sorted(config.issuers), "attestations": sorted(config.attestations),
            "revocations": sorted(config.revocations),
        })
        self.last_error = None
        self.last_checkpoint = config.start_position
        self.backlog = 0
        with closing(sqlite3.connect(state_path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
        with self.write() as db:
            existing = db.execute("SELECT digest FROM campaign_config").fetchone()
            if existing is None:
                db.execute("INSERT INTO campaign_config VALUES (?)", (policy,))
                db.execute("INSERT INTO campaign_cursor VALUES (?,NULL)", (config.start_position,))
            elif existing[0] != policy:
                raise ValueError("Correlation policy changed for an existing checkpoint")

    @contextmanager
    def write(self):
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def metric(db, reason):
        db.execute("""INSERT INTO campaign_metrics VALUES (?,1)
                      ON CONFLICT(reason) DO UPDATE SET count=count+1""", (reason,))

    def stats(self):
        with closing(sqlite3.connect(self.path, timeout=1)) as db:
            count = db.execute("SELECT count(*) FROM campaign_revision WHERE delivered=0").fetchone()[0]
            cursor = db.execute("SELECT height FROM campaign_cursor").fetchone()[0]
            return cursor, count, dict(db.execute("SELECT reason,count FROM campaign_metrics"))

    def registry(self, up_to, revoked):
        by_event, wallets = {}, {}
        with closing(sqlite3.connect(self.source, uri=True, timeout=1)) as db:
            for ident in sorted(self.config.attestations - revoked):
                row = db.execute("""SELECT e.evidence FROM v2_chain_events e JOIN v2_logging_events l USING(position)
                                    WHERE l.event_id=? AND e.position<=?""", (ident, up_to)).fetchone()
                if row is None:
                    continue
                try:
                    value = parse_json(row[0])["evidence"]
                    if value["kind"] != "scope_attestation" or value["schema_version"] != 1:
                        continue
                    link = parse_as(ScopeLink, value["link"])
                except (KeyError, TypeError, ValueError):
                    continue
                if link.issuer not in self.config.issuers or link.support in (ident, link.event_id):
                    continue
                support = db.execute("""SELECT e.evidence FROM v2_chain_events e JOIN v2_logging_events l USING(position)
                                        WHERE l.event_id=? AND e.position<=?""", (link.support, up_to)).fetchone()
                if support is None or not self.supports(support[0], link):
                    continue
                if link.event_id is None:
                    wallets.setdefault((link.chain, link.wallet), []).append((ident, link))
                else:
                    by_event.setdefault(link.event_id, []).append((ident, link))
        return by_event, wallets

    @staticmethod
    def supports(raw, link):
        try:
            support = parse_json(raw)["evidence"]
        except (KeyError, TypeError, ValueError):
            return False
        return support == {"kind": "scope_link_evidence", "schema_version": 1,
                           "relationship": link.model_dump(mode="json", exclude={"support"})}

    @staticmethod
    def link_for(event, registry, accepted):
        by_event, wallets = registry
        if event.layer == "wallet":
            if event.entity.kind != "address":
                return None
            candidates = wallets.get((event.details.chain_ref, event.entity.value.lower()), ())
        else:
            candidates = [(ref, item) for ref, item in by_event.get(event.id, ()) if item.entity == event.entity]
        valid = [(ref, item) for ref, item in candidates
                 if item.valid_from <= event.ts < item.valid_until and accepted < item.valid_until]
        if not valid:
            return None
        if len({item.key for _, item in valid}) != 1:
            return False
        return min(valid, key=lambda entry: (-entry[1].weight, entry[0]))

    def step(self, now, limit=100):
        with self.write() as db:
            cursor, started = db.execute("SELECT height,started FROM campaign_cursor").fetchone()
            cutoff = now - timedelta(seconds=self.config.window_seconds + self.config.late_seconds)
            db.execute("DELETE FROM campaign_unlinked WHERE stamp<?", (cutoff.isoformat(),))
            rows = evidence_page(self.source, cursor, limit)
            for position, data, algorithm, digest, accepted_ns in rows:
                self.ingest(db, position, data, algorithm, digest, utc(accepted_ns))
                cursor = position
            if len(rows) < limit:
                self.close_due(db, now)
            db.execute("UPDATE campaign_cursor SET height=?, started=?", (cursor, started or now.isoformat()))
            self.backlog = db.execute("SELECT count(*) FROM campaign_revision WHERE delivered=0").fetchone()[0]
        self.last_checkpoint = cursor
        return len(rows)

    def ingest(self, db, position, data, algorithm, digest, accepted, *, registry_position=None, resolved_at=None):
        try:
            wrapper = parse_json(data)
            payload = wrapper["evidence"]
            if (isinstance(payload, dict) and payload.get("kind") == "scope_revocation"
                    and wrapper["event_id"] in self.config.revocations):
                self.revoke(db, payload)
                self.retry_links(db, position, accepted)
                return
            if (isinstance(payload, dict) and payload.get("kind") in {"scope_attestation", "scope_link_evidence"}
                    and self.config.attestations):
                self.retry_links(db, position, accepted)
                return
            if not isinstance(payload, dict) or "layer" not in payload:
                self.metric(db, "ineligible_record")
                return
            version = payload.pop("schema_version", 0)
            observed_time = payload.pop("observation_time", None)
            if version not in (0, 1):
                self.metric(db, "unsupported_version")
                return
            event = parse_as(SecurityEvent, payload)
            if wrapper["event_id"] != event.id:
                raise ValueError("Evidence envelope identity mismatch")
            normalized = NormalizedEvent(
                source_version=version, original_id=event.id, layer=event.layer, event_type=event.type,
                event_time=event.ts, observation_time=observed_time, accepted_time=accepted, severity=event.severity,
                confidence=event.confidence, entity=event.entity, evidence_position=position,
                evidence_digest=f"{algorithm}:{digest}", chain=event.details.chain_ref, block_hash=event.details.block_hash,
                transaction=event.details.tx_hash,
            )
        except (KeyError, TypeError, ValueError):
            self.metric(db, "malformed_record")
            return
        if event.layer == "wallet" and event.type in ("wallet_observation_orphaned", "wallet_observation_restored"):
            self.correct(db, event)
            return
        stage = STAGES.get((event.layer, event.type))
        if stage is None:
            self.metric(db, "ineligible_event")
            return
        if db.execute("SELECT 1 FROM campaign_input WHERE id=?", (event.id,)).fetchone():
            self.metric(db, "duplicate_event")
            return
        revoked = frozenset(row[0] for row in db.execute("SELECT id FROM campaign_revoked"))
        registry = self.registry(registry_position or position, revoked)
        valid_at = resolved_at or accepted
        result = self.link_for(event, registry, valid_at)
        if not result:
            self.metric(db, "ambiguous_link" if result is False else "missing_link")
            self.defer(db, event, position, data, algorithm, digest, accepted, registry_position)
            return
        reference, link = result
        if event.layer != "wallet" and not any(
            wallet_link.key == link.key and wallet_link.valid_from <= event.ts < wallet_link.valid_until
            and valid_at < wallet_link.valid_until
            for _, wallet_link in registry[1].get((link.chain, link.wallet), ())
        ):
            self.metric(db, "missing_wallet_registration")
            self.defer(db, event, position, data, algorithm, digest, accepted, registry_position)
            return
        scopes = db.execute("SELECT newest FROM campaign_scope WHERE scope=?", (link.key,)).fetchone()
        if scopes and event.ts < datetime.fromisoformat(scopes[0]) - timedelta(seconds=self.config.late_seconds):
            self.metric(db, "late_event")
            db.execute("DELETE FROM campaign_unlinked WHERE id=?", (event.id,))
            return
        if db.execute("SELECT count(*) FROM campaign_input").fetchone()[0] >= self.config.event_limit:
            raise CapacityError("Correlation observation capacity reached")
        try:
            observation = Projection(
                **(normalized.model_dump() | {"chain": link.chain}), relationship=reference, support=link.support,
                relationship_confidence=link.weight,
            )
        except ValidationError:
            self.metric(db, "malformed_projection")
            return
        stamp = event.ts.isoformat()
        db.execute("INSERT INTO campaign_input(id,scope,stage,stamp,payload) VALUES (?,?,?,?,?)",
                   (event.id, link.key, stage, stamp, observation.model_dump_json()))
        db.execute("DELETE FROM campaign_unlinked WHERE id=?", (event.id,))
        db.execute("""INSERT INTO campaign_scope VALUES (?,?)
                      ON CONFLICT(scope) DO UPDATE SET newest=max(newest,excluded.newest)""", (link.key, stamp))
        self.evaluate(db, link.key, link)

    def defer(self, db, event, position, data, algorithm, digest, accepted, registry_position):
        if registry_position is not None:
            return
        retained = db.execute("SELECT count(*) FROM campaign_unlinked").fetchone()[0]
        if retained >= self.config.event_limit:
            raise CapacityError("Correlation unlinked observation capacity reached")
        db.execute("INSERT OR IGNORE INTO campaign_unlinked VALUES (?,?,?,?,?,?,?)",
                   (event.id, position, data, algorithm, digest, accepted.isoformat(), event.ts.isoformat()))

    def retry_links(self, db, position, accepted):
        pending = db.execute("""SELECT position,raw,algorithm,digest,accepted FROM campaign_unlinked
                                ORDER BY position""").fetchall()
        for original, data, algorithm, digest, observed in pending:
            self.ingest(db, original, data, algorithm, digest, datetime.fromisoformat(observed),
                        registry_position=position, resolved_at=accepted)

    def evaluate(self, db, scope, link=None):
        active = [CampaignIncident.model_validate_json(row[0]) for row in
                  db.execute("SELECT payload FROM campaign_state WHERE scope=? ORDER BY id", (scope,))]
        observations = [(stage, Projection.model_validate_json(raw), campaign, invalid) for stage, raw, campaign, invalid
                        in db.execute("""SELECT stage,payload,campaign,invalid FROM campaign_input
                                         WHERE scope=? ORDER BY stamp,id""", (scope,))]
        for prior in active:
            chosen = self.select(observations, prior.constituent_ids[0], prior.id)
            if prior.status == "closed" and chosen and all(
                event_id in {item.original_id for item in chosen} for event_id in prior.constituent_ids
            ):
                continue
            if not chosen or confidence(chosen) < .54:
                if prior.status != "retracted":
                    self.save(db, prior.model_copy(update={"revision": prior.revision + 1, "status": "retracted",
                                                           "explanation": "Required canonical evidence was withdrawn."}))
            else:
                self.update(db, prior.id, prior.scope, prior.chain, prior.wallet, chosen, prior)
        if link is None:
            return
        for stage, item, _, invalid in observations:
            if stage != "recon" or invalid:
                continue
            if any(prior.first <= item.event_time <= prior.first + timedelta(seconds=self.config.window_seconds)
                   for prior in active):
                continue
            chosen = self.select(observations, item.original_id, None)
            if chosen and confidence(chosen) >= .54:
                if db.execute("SELECT count(*) FROM campaign_state WHERE deadline>=?",
                              (item.event_time.isoformat(),)).fetchone()[0] >= self.config.group_limit:
                    raise CapacityError("Correlation campaign capacity reached")
                ident = identity("campaign", RULE, 1, scope, item.original_id)
                self.update(db, ident, scope, link.chain, link.wallet, chosen)
                break

    def select(self, observations, recon_id, owner):
        ordered = [(stage, item) for stage, item, assigned, invalid in observations
                   if not invalid and assigned in (None, owner)]
        recon = next((item for stage, item in ordered if stage == "recon" and item.original_id == recon_id), None)
        if recon is None:
            return ()
        ready = [recon]
        deadline = recon.event_time + timedelta(seconds=self.config.window_seconds)
        for target in ("access", "execution", "impact"):
            previous = ready[-1]
            for stage, candidate in ordered:
                if stage != target or candidate.event_time > deadline:
                    continue
                same_block = (target == "impact" and candidate.event_time == previous.event_time
                              and candidate.block_hash is not None and candidate.block_hash == previous.block_hash)
                if candidate.event_time > previous.event_time or same_block:
                    if same_block:
                        candidate = candidate.model_copy(update={"relationship_confidence": min(
                            .75, candidate.relationship_confidence)})
                    ready.append(candidate)
                    break
            else:
                break
        return tuple(ready) if len(ready) >= 3 else ()

    def update(self, db, ident, scope, chain, wallet, chosen, prior=None):
        ids = tuple(item.original_id for item in chosen)
        complete = len(chosen) == 4
        status = "complete" if complete else "partial"
        if prior and prior.constituent_ids == ids and prior.status == status:
            return
        incident = CampaignIncident(
            id=ident, revision=prior.revision + 1 if prior else 1, scope=scope, chain=chain, wallet=wallet,
            constituent_ids=ids, stages=("recon", "access", "execution", "impact")[:len(chosen)],
            observations=chosen, confidence=confidence(chosen), severity="critical" if complete else "high",
            first=chosen[0].event_time, latest=chosen[-1].event_time, status=status,
            explanation=("Distinct stages share explicit evidence for an operational scope. "
                         + ("Impact is observed on the same wallet without attributing individual loss."
                            if complete else "Impact evidence is pending.")),
        )
        db.executemany("UPDATE campaign_input SET campaign=? WHERE id=? AND scope=?",
                       [(ident, item.original_id, scope) for item in chosen])
        self.save(db, incident)

    def save(self, db, incident):
        deadline = incident.first + timedelta(seconds=self.config.window_seconds + self.config.late_seconds)
        expiry = deadline + timedelta(days=self.config.retention_days)
        raw = incident.model_dump_json()
        db.execute("""INSERT INTO campaign_state VALUES (?,?,?,?,?)
                      ON CONFLICT(id) DO UPDATE SET payload=excluded.payload""",
                   (incident.id, incident.scope, deadline.isoformat(), expiry.isoformat(), raw))
        db.execute("INSERT INTO campaign_revision(id,payload,expiry) VALUES (?,?,?)",
                   (incident.revision_id, raw, expiry.isoformat()))

    def correct(self, db, event):
        related = event.details.related_event
        rows = db.execute("SELECT scope,payload FROM campaign_input WHERE id=?", (related,)).fetchall()
        revoked = frozenset(row[0] for row in db.execute("SELECT id FROM campaign_revoked"))
        for scope, raw in rows:
            original = Projection.model_validate_json(raw)
            if original.chain != event.details.chain_ref:
                continue
            invalid = int(event.type == "wallet_observation_orphaned" or original.relationship in revoked)
            db.execute("UPDATE campaign_input SET invalid=? WHERE id=? AND scope=?", (invalid, related, scope))
            self.evaluate(db, scope)
        if not rows:
            self.metric(db, "correction_unresolved")

    def revoke(self, db, payload):
        if (set(payload) != {"kind", "schema_version", "issuer", "attestation"} or payload["schema_version"] != 1
                or payload["issuer"] not in self.config.issuers or payload["attestation"] not in self.config.attestations):
            self.metric(db, "malformed_revocation")
            return
        db.execute("INSERT OR IGNORE INTO campaign_revoked VALUES (?)", (payload["attestation"],))
        for event_id, scope, raw in db.execute("SELECT id,scope,payload FROM campaign_input WHERE invalid=0").fetchall():
            if Projection.model_validate_json(raw).relationship == payload["attestation"]:
                db.execute("UPDATE campaign_input SET invalid=1 WHERE id=? AND scope=?", (event_id, scope))
                self.evaluate(db, scope)

    def close_due(self, db, now):
        stamp = now.isoformat()
        for (raw,) in db.execute("SELECT payload FROM campaign_state WHERE deadline<? ORDER BY deadline,id", (stamp,)):
            prior = CampaignIncident.model_validate_json(raw)
            if prior.status in ("partial", "complete"):
                self.save(db, prior.model_copy(update={"revision": prior.revision + 1, "status": "closed"}))
        cutoff = (now - timedelta(seconds=self.config.window_seconds + self.config.late_seconds)).isoformat()
        db.execute("DELETE FROM campaign_input WHERE campaign IS NULL AND stamp<?", (cutoff,))
        db.execute("DELETE FROM campaign_input WHERE campaign IN (SELECT id FROM campaign_state WHERE expire<?)",
                   (stamp,))
        db.execute("DELETE FROM campaign_state WHERE expire<?", (stamp,))
        db.execute("DELETE FROM campaign_revision WHERE delivered=1 AND expiry<?", (stamp,))
        db.execute("DELETE FROM campaign_scope WHERE newest<?", (cutoff,))

    def publish(self, logger, alerts):
        with closing(sqlite3.connect(self.path, timeout=1)) as db:
            pending = db.execute("""SELECT id,payload FROM campaign_revision WHERE delivered=0
                                    ORDER BY rowid LIMIT 100""").fetchall()
        for ident, raw in pending:
            incident = CampaignIncident.model_validate_json(raw)
            logger.accept(ident, incident.model_dump(mode="json"))
            alerts.campaign(incident, ident)
            with self.write() as db:
                db.execute("UPDATE campaign_revision SET delivered=1 WHERE id=?", (ident,))
        return len(pending)

    async def run(self):
        while True:
            try:
                await asyncio.to_thread(self.step, datetime.now(timezone.utc))
                self.last_error = None
            except (CapacityError, sqlite3.Error, ValueError):
                if self.last_error is None:
                    LOG.warning("v7_correlation_unavailable")
                self.last_error = "correlation_processing_unavailable"
            await asyncio.sleep(.1)
