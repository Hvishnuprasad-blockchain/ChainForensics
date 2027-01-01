"""Durable, read-only projection of V2 journal observations into V8 scores."""

import asyncio
import json
import logging
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

from cf_v2.canonical import canonical_bytes
from cf_v2.correlation import CampaignIncident, STAGES, evidence_page, evidence_uri, utc
from cf_v2.gateway.policy import Route
from cf_v2.security_event import SecurityEvent
from cf_v2.threat_score import VERSION, calculate, classify

LOG = logging.getLogger(__name__)
THREAT_ROUTE = Route("/api/v2/incidents/{incident_id}/threat", permission="operate", schema="empty", deadline=2)
WINDOW = timedelta(days=7)
ADDRESS = re.compile(r"0x[0-9a-f]{40}")
CHAIN = re.compile(r"[1-9][0-9]*:0x[0-9a-f]{64}")
INCIDENT = re.compile(r"[A-Za-z0-9._~-]{1,255}")
CORRECTIONS = {"wallet_observation_orphaned": 0, "wallet_observation_restored": 1}
SCHEMA = (
    """CREATE TABLE IF NOT EXISTS v8_threat_cursor (
        singleton INTEGER PRIMARY KEY CHECK (singleton=1), source TEXT NOT NULL,
        position INTEGER NOT NULL, accepted INTEGER NOT NULL, digest TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS v8_threat_observation (
        id TEXT PRIMARY KEY, incident TEXT NOT NULL, position INTEGER NOT NULL UNIQUE,
        stamp TEXT NOT NULL, source TEXT, family TEXT, origin TEXT NOT NULL, active INTEGER NOT NULL,
        evidence TEXT NOT NULL, payload BLOB NOT NULL, accepted INTEGER NOT NULL
    )""",
    """CREATE INDEX IF NOT EXISTS v8_threat_recurrence
        ON v8_threat_observation(source,family,active,stamp,incident,id)""",
    """CREATE INDEX IF NOT EXISTS v8_threat_incident
        ON v8_threat_observation(incident,active,stamp,id)""",
    """CREATE TABLE IF NOT EXISTS v8_threat_wallet_state (
        chain TEXT NOT NULL, event TEXT NOT NULL, active INTEGER NOT NULL, PRIMARY KEY(chain,event)
    )""",
    """CREATE TABLE IF NOT EXISTS v8_threat_campaign (
        id TEXT PRIMARY KEY, revision INTEGER NOT NULL, first TEXT NOT NULL, deadline TEXT NOT NULL,
        position INTEGER NOT NULL, evidence TEXT NOT NULL, payload BLOB NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS v8_threat_revoked (id TEXT PRIMARY KEY)""",
    """CREATE TABLE IF NOT EXISTS v8_threat_revision (
        incident TEXT NOT NULL, position INTEGER NOT NULL, revision TEXT NOT NULL UNIQUE,
        payload BLOB NOT NULL, PRIMARY KEY(incident,position)
    )""",
)


def _source(event, trusted_rpc):
    # Journal flow replay uses a dataset client ID. RPC capture deployments may
    # explicitly attest that their journal has a trusted, scoped IP provenance.
    if event.entity.kind == "ip" and (event.layer == "flow" or event.layer == "rpc" and trusted_rpc):
        return canonical_bytes([event.layer, event.entity.value]).decode()
    if event.layer == "wallet" and CHAIN.fullmatch(event.details.chain_ref or ""):
        actor = {
            "wallet_unexpected_operator_tx_possible_key_compromise": event.entity.value,
            "wallet_unauthorized_contract_success": event.details.counterparty,
        }.get(event.type)
        if actor and ADDRESS.fullmatch(actor.lower()):
            return canonical_bytes(["wallet", event.details.chain_ref, actor.lower()]).decode()
    return None


def _confidence_and_event(payload):
    confidence = payload.get("confidence")
    if type(confidence) not in (int, Decimal) or not 0 <= confidence <= 1:
        # Validate the envelope independently so a bad score input is visible.
        payload = payload | {"confidence": 0}
    payload = {key: value for key, value in payload.items() if key not in {"schema_version", "observation_time"}}
    return confidence, SecurityEvent.model_validate_json(canonical_bytes(payload))


def _decode(raw):
    return json.loads(raw, parse_float=Decimal)


def _shift(stamp, delta):
    try:
        return stamp + delta
    except OverflowError:
        edge = datetime.min if delta < timedelta() else datetime.max
        return edge.replace(tzinfo=stamp.tzinfo)


class ThreatProjection:
    def __init__(self, path, journal, provider, *, correlation=None, trusted_rpc=False, fixture_host_authority=None):
        target, source = Path(path).resolve(), Path(journal).resolve()
        if target == source or not source.is_file() or target.suffix != ".sqlite3":
            raise ValueError("Threat projection requires separate state and journal files")
        self.path, self.source, self.provider = target, evidence_uri(source), provider
        self.correlation, self.trusted_rpc = correlation, trusted_rpc
        self.fixture_host_authority = fixture_host_authority
        campaign_config = None
        if correlation:
            keys = {"issuers", "attestations", "revocations"}
            campaign_config = correlation.config.model_dump(mode="json", exclude=keys)
            campaign_config.update({key: sorted(getattr(correlation.config, key)) for key in keys})
        configuration = [self.source, provider.algorithm.value, trusted_rpc, campaign_config]
        if fixture_host_authority is not None:
            configuration.append("host_fixture_v1")
        binding = canonical_bytes(configuration).decode()
        with self.write() as db:
            tables = {name for (name,) in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            if tables and "v8_threat_cursor" not in tables:
                raise ValueError("Threat projection cannot use an existing application database")
            for statement in SCHEMA:
                db.execute(statement)
            db.execute("INSERT OR IGNORE INTO v8_threat_cursor VALUES (1,?,0,0,NULL)", (binding,))
            if db.execute("SELECT source FROM v8_threat_cursor").fetchone()[0] != binding:
                raise ValueError("Threat projection belongs to a different scoring configuration")
        self.healthy = True

    @contextmanager
    def write(self):
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db

    def identity(self, *parts):
        digest, _ = self.provider.evidence([VERSION, *parts])
        return f"v8-{digest.hex}"

    def get(self, incident):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            row = db.execute("SELECT revision,position,payload FROM v8_threat_revision WHERE incident=? "
                             "ORDER BY position DESC LIMIT 1", (incident,)).fetchone()
            if row is None:
                row = db.execute("SELECT r.revision,r.position,r.payload FROM v8_threat_observation o "
                                 "JOIN v8_threat_revision r USING(incident) WHERE o.id=? "
                                 "ORDER BY r.position DESC LIMIT 1", (incident,)).fetchone()
        if row is None:
            return {"incident_id": incident, "status": "unscored", "reason": "no_v8_evidence", "formula_version": VERSION}
        return json.loads(row[2]) | {"revision_id": row[0], "evidence_watermark": row[1]}

    async def run(self):
        while True:
            try:
                count = await asyncio.to_thread(self.step)
                self.healthy = True
            except (OSError, sqlite3.Error, ValueError):
                if self.healthy:
                    LOG.error("v8_threat_projection_unavailable")
                self.healthy, count = False, 0
            await asyncio.sleep(0 if count == 100 else 0.25)

    def step(self, limit=100):
        with self.write() as db:
            cursor, watermark_time, last_digest = db.execute(
                "SELECT position,accepted,digest FROM v8_threat_cursor").fetchone()
            rows = evidence_page(self.source, max(0, cursor - 1), limit + bool(cursor))
            if cursor:
                if not rows or rows[0][0] != cursor or f"{rows[0][2]}:{rows[0][3]}" != last_digest:
                    raise ValueError("Threat journal checkpoint no longer matches")
                rows = rows[1:]
            for position, data, algorithm, digest, accepted in rows:
                if position != cursor + 1:
                    raise ValueError("Incomplete threat evidence history")
                watermark_time = max(watermark_time, accepted)
                snapshot = (position, f"{algorithm}:{digest}", watermark_time)
                self.ingest(db, snapshot, data)
                cursor, last_digest = position, snapshot[1]
            db.execute("UPDATE v8_threat_cursor SET position=?,accepted=?,digest=?", (cursor, watermark_time, last_digest))
        return len(rows)

    def ingest(self, db, snapshot, data):
        position, evidence, accepted = snapshot
        wrapped = _decode(data)
        payload, ident = wrapped["evidence"], wrapped["event_id"]
        if not isinstance(payload, dict):
            return
        if payload.get("kind") == "host_integrity_observation":
            if self.fixture_host_authority is not None:
                self.host_observation(db, snapshot, ident, payload)
            return
        if payload.get("kind") == "campaign_alert" and self.correlation:
            self.campaign_revision(db, snapshot, ident, payload)
            return
        if payload.get("kind") in ("scope_attestation", "scope_link_evidence", "scope_revocation") and self.correlation:
            self.relationship_change(db, snapshot, ident, payload)
            return
        if "layer" not in payload or payload.get("schema_version", 0) not in (0, 1):
            return
        try:
            _, event = _confidence_and_event(payload)
        except ValueError:
            return
        if event.id != ident:
            return
        if event.layer == "wallet" and event.type in CORRECTIONS:
            self.wallet_correction(db, snapshot, event)
            return
        incident = event.incident_ref
        if not incident or not INCIDENT.fullmatch(incident) or incident.startswith(("v7-", "v8-")):
            incident = self.identity("incident", event.layer, ident)
        source = _source(event, self.trusted_rpc)
        classification = classify(event.layer, event.type)
        family = classification[0] if classification and classification[0] != "benign" else None
        origin = self.identity("journal_origin", event.layer, ident)
        if event.layer == "wallet" and event.details.tx_hash and event.details.chain_ref:
            origin = self.identity("wallet_origin", event.details.chain_ref, event.details.tx_hash,
                                   event.details.event_position, event.type, event.entity.value)
        change = db.execute("SELECT active FROM v8_threat_wallet_state WHERE chain=? AND event=?",
                            (event.details.chain_ref, ident)).fetchone() if event.layer == "wallet" else None
        stamp = event.ts.isoformat(timespec="microseconds")
        db.execute("INSERT INTO v8_threat_observation VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                   (ident, incident, position, stamp, source, family, origin, change[0] if change else 1,
                    evidence, canonical_bytes(payload), accepted))
        self.refresh_observation(db, snapshot, incident, stamp, source, family)

    def host_observation(self, db, snapshot, ident, payload):
        from cf_v2.host_integrity import HostJournalObservation, assess_fixture

        position, digest, accepted = snapshot
        try:
            record = HostJournalObservation.model_validate_json(canonical_bytes(payload))
            comparison = record.comparison
            asset = comparison.asset
            incident = self.identity("host_integrity", asset.scope, asset.host, asset.asset,
                                     comparison.collection_run, comparison.evidence)
            if incident != ident:
                return
            result = assess_fixture(self.fixture_host_authority, record.baseline, record.measurement,
                                    record.change_control, comparison, accepted // 1_000_000)
        except ValueError:
            return
        references = result.pop("evidence", [])
        self.append(db, snapshot, incident, result | {"evidence": {"position": position, "digest": digest},
                                                     "support_references": references, "host_policy": "fixture_only"})

    def wallet_correction(self, db, snapshot, event):
        chain, original = event.details.chain_ref, event.details.related_event
        if not chain or not CHAIN.fullmatch(chain) or not original:
            return
        active = CORRECTIONS[event.type]
        db.execute("INSERT INTO v8_threat_wallet_state VALUES (?,?,?) ON CONFLICT(chain,event) "
                   "DO UPDATE SET active=excluded.active", (chain, original, active))
        row = db.execute("SELECT * FROM v8_threat_observation WHERE id=?", (original,)).fetchone()
        if row is not None:
            _, prior = _confidence_and_event(_decode(row["payload"]))
            if prior.layer == "wallet" and prior.details.chain_ref == chain:
                db.execute("UPDATE v8_threat_observation SET active=? WHERE id=?", (active, original))
                self.refresh_observation(db, snapshot, row["incident"], row["stamp"], row["source"], row["family"])
        if self.correlation:
            window = timedelta(seconds=self.correlation.config.window_seconds)
            self.refresh_campaign_window(db, snapshot, _shift(event.ts, -window), _shift(event.ts, window))

    def refresh_observation(self, db, snapshot, incident, stamp, source, family):
        self.refresh(db, snapshot, incident)
        if source is not None and family is not None:
            end = _shift(datetime.fromisoformat(stamp), WINDOW).isoformat(timespec="microseconds")
            affected = db.execute("SELECT DISTINCT incident FROM v8_threat_observation "
                                  "WHERE source=? AND family=? AND active=1 AND stamp>? AND stamp<=? AND incident<>? "
                                  "ORDER BY incident", (source, family, stamp, end, incident)).fetchall()
            for (other,) in affected:
                self.refresh(db, snapshot, other)

    def recurrence(self, db, row):
        if row["source"] is None or row["family"] is None:
            return [], set(), set(), "source_unavailable"
        stamp = datetime.fromisoformat(row["stamp"])
        start = _shift(stamp, -WINDOW).isoformat(timespec="microseconds")
        prior = db.execute("SELECT id,incident,origin,position,evidence FROM v8_threat_observation "
                           "WHERE source=? AND family=? AND active=1 AND stamp>=? AND stamp<? "
                           "AND incident<>? AND origin<>? ORDER BY stamp,id",
                           (row["source"], row["family"], start, row["stamp"], row["incident"], row["origin"]))
        refs, seen_incidents, seen_origins, evidence_ids = [], set(), set(), set()
        for item in prior:
            evidence_ids.add(item["id"])
            if item["incident"] not in seen_incidents and item["origin"] not in seen_origins:
                refs.append({"incident_id": item["incident"], "position": item["position"], "digest": item["evidence"]})
                seen_incidents.add(item["incident"])
            seen_origins.add(item["origin"])
        return refs, evidence_ids, seen_origins, "available"

    def refresh(self, db, snapshot, incident):
        row = db.execute("SELECT * FROM v8_threat_observation WHERE incident=? AND active=1 "
                         "ORDER BY stamp DESC,id DESC LIMIT 1", (incident,)).fetchone()
        if row is None:
            self.append(db, snapshot, incident, {"status": "unscored", "reason": "evidence_orphaned",
                                                 "formula_version": VERSION})
            return
        confidence, event = _confidence_and_event(_decode(row["payload"]))
        prior, excluded, origins, recurrence_status = self.recurrence(db, row)
        for event_id, origin in db.execute("SELECT id,origin FROM v8_threat_observation WHERE incident=?", (incident,)):
            excluded.add(event_id)
            origins.add(origin)
        campaign_status, campaign = self.campaign_context(db, snapshot, event, row, excluded, origins)
        result = calculate(event.layer, event.type, confidence, recurrence_count=len(prior),
                           recurrence_status=recurrence_status, campaign_status=campaign_status)
        self.append(db, snapshot, incident, result | {
            "evidence": {"position": row["position"], "digest": row["evidence"]},
            "recurrence_evidence": prior, "campaign_evidence": campaign,
        })

    def append(self, db, snapshot, incident, result):
        position, _, _ = snapshot
        payload = canonical_bytes(result | {"incident_id": incident})
        previous = db.execute("SELECT payload FROM v8_threat_revision WHERE incident=? "
                              "ORDER BY position DESC LIMIT 1", (incident,)).fetchone()
        if previous is None or previous[0] != payload:
            revision = self.identity("revision", incident, position, result)
            db.execute("INSERT INTO v8_threat_revision VALUES (?,?,?,?)", (incident, position, revision, payload))

    def campaign_revision(self, db, snapshot, ident, payload):
        position, evidence, _ = snapshot
        try:
            campaign = CampaignIncident.model_validate_json(canonical_bytes(payload))
        except ValueError:
            return
        if ident != campaign.revision_id:
            return
        prior = db.execute("SELECT * FROM v8_threat_campaign WHERE id=?", (campaign.id,)).fetchone()
        if prior is not None and campaign.revision <= prior["revision"]:
            return
        deadline = _shift(campaign.first, timedelta(seconds=self.correlation.config.window_seconds))
        first = campaign.first.isoformat(timespec="microseconds")
        db.execute("INSERT INTO v8_threat_campaign VALUES (?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                   "revision=excluded.revision,first=excluded.first,deadline=excluded.deadline,position=excluded.position,"
                   "evidence=excluded.evidence,payload=excluded.payload",
                   (campaign.id, campaign.revision, first, deadline.isoformat(timespec="microseconds"), position,
                    evidence, canonical_bytes(payload)))
        status = campaign.status
        if status == "closed":
            status = "complete" if campaign.stages == ("recon", "access", "execution", "impact") else "partial"
        result = calculate("campaign", status, payload["confidence"], recurrence_status="source_unavailable",
                           campaign_status="campaign_incident")
        self.append(db, snapshot, campaign.id, result | {"evidence": {"position": position, "digest": evidence},
                                                        "campaign_revision": ident, "campaign_status": campaign.status})
        self.refresh_campaign_window(db, snapshot, campaign.first, deadline, exclude=campaign.id)

    def relationship_change(self, db, snapshot, ident, payload):
        config = self.correlation.config
        if (payload["kind"] == "scope_revocation" and ident in config.revocations
                and set(payload) == {"kind", "schema_version", "issuer", "attestation"}
                and payload["schema_version"] == 1 and isinstance(payload["issuer"], str)
                and payload["issuer"] in config.issuers and isinstance(payload["attestation"], str)
                and payload["attestation"] in config.attestations):
            db.execute("INSERT OR IGNORE INTO v8_threat_revoked VALUES (?)", (payload["attestation"],))
        elif payload["kind"] != "scope_link_evidence" and (
                payload["kind"] != "scope_attestation" or ident not in config.attestations):
            return
        # Refresh all potentially applicable incidents once even where campaigns overlap.
        potential = db.execute("SELECT DISTINCT o.incident FROM v8_threat_observation o JOIN v8_threat_campaign c "
                               "ON o.stamp BETWEEN c.first AND c.deadline WHERE o.active=1 AND o.incident<>c.id "
                               "ORDER BY o.incident").fetchall()
        for (incident,) in potential:
            self.refresh(db, snapshot, incident)

    def refresh_campaign_window(self, db, snapshot, first, deadline, exclude=""):
        affected = db.execute("SELECT DISTINCT incident FROM v8_threat_observation WHERE active=1 "
                              "AND stamp BETWEEN ? AND ? AND incident<>? ORDER BY incident",
                              (first.isoformat(timespec="microseconds"), deadline.isoformat(timespec="microseconds"),
                               exclude)).fetchall()
        for (incident,) in affected:
            self.refresh(db, snapshot, incident)

    def campaign_context(self, db, snapshot, event, row, excluded, origins):
        if self.correlation is None:
            return "unavailable", None
        if event.layer not in {"flow", "rpc", "wallet", "gateway"}:
            return "absent", None
        options = db.execute("SELECT * FROM v8_threat_campaign WHERE first<=? AND deadline>=? AND id<>? ORDER BY id",
                             (row["stamp"], row["stamp"], row["incident"])).fetchall()
        if not options:
            return "absent", None
        position, _, accepted = snapshot
        revoked = frozenset(item[0] for item in db.execute("SELECT id FROM v8_threat_revoked"))
        registry = self.correlation.registry(position, revoked)
        as_of = utc(accepted)
        target = self.correlation.link_for(event, registry, as_of)
        if not target or not any(
            registration.key == target[1].key and registration.valid_from <= event.ts < registration.valid_until
            and as_of < registration.valid_until for _, registration in registry[1].get(
                (target[1].chain, target[1].wallet), ())
        ):
            return "relationship_unavailable", None
        reason = "absent"
        for candidate in options:
            campaign = CampaignIncident.model_validate_json(candidate["payload"])
            if (campaign.scope, campaign.chain, campaign.wallet) != (target[1].key, target[1].chain, target[1].wallet):
                continue
            reason = campaign.status
            if campaign.status not in {"complete", "closed"}:
                continue
            reason = "partial"
            stages = ("recon", "access", "execution", "impact")
            observations = campaign.observations
            ids = tuple(item.original_id for item in observations)
            if (campaign.stages != stages or len(set(ids)) != 4 or ids != campaign.constituent_ids
                    or tuple(STAGES.get((item.layer, item.event_type)) for item in observations) != stages):
                continue
            reason = "overlapping"
            if excluded.intersection(ids):
                continue
            reason = self.campaign_provenance(db, campaign, target, registry, as_of, origins.copy())
            if reason == "eligible":
                return reason, {"position": candidate["position"], "digest": candidate["evidence"],
                                "campaign_id": campaign.id, "relationship": target[0],
                                "support": target[1].support, "observations": [
                                    {"position": item.evidence_position, "digest": item.evidence_digest,
                                     "relationship": item.relationship, "support": item.support}
                                    for item in observations]}
        return reason, None

    def campaign_provenance(self, db, campaign, target, registry, as_of, origins):
        previous = None
        for item in campaign.observations:
            row = db.execute("SELECT * FROM v8_threat_observation WHERE id=?", (item.original_id,)).fetchone()
            if row is None or not row["active"] or row["position"] != item.evidence_position or row["evidence"] != item.evidence_digest:
                return "evidence_unavailable"
            if row["origin"] in origins:
                return "overlapping"
            origins.add(row["origin"])
            _, event = _confidence_and_event(_decode(row["payload"]))
            link = self.correlation.link_for(event, registry, as_of)
            if (not link or link[0] != item.relationship or link[1].support != item.support or link[1].key != target[1].key
                    or event.ts != item.event_time or event.type != item.event_type or event.layer != item.layer):
                return "relationship_unavailable"
            if previous and (item.event_time < previous.event_time or item.event_time == previous.event_time
                             and (item.event_type != "wallet_unexpected_balance_drop" or not item.block_hash
                                  or item.block_hash != previous.block_hash)):
                return "evidence_unavailable"
            previous = item
        return "eligible"
