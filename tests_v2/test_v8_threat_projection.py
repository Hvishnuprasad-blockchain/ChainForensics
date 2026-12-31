import asyncio
import os
import sqlite3
from contextlib import closing
from datetime import timedelta
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from cf_v2.correlation import Correlation, CorrelationConfig, ScopeLink
from cf_v2.flags import Flags, LoggingMode, MonitorMode, Switch
from cf_v2.gateway.app import Gateway, Settings
from cf_v2.gateway.evidence import Evidence
from cf_v2.hash_provider import HashProvider
from cf_v2.security_event import EventEntity, RedactedDetails, SecurityEvent
from cf_v2.threat_projection import ThreatProjection
from tests_v2.test_gateway import ORIGIN, RecordingLogger, bearer, creds
from tests_v2.test_v7_correlation import CHAIN, NOW, WALLET, append, build, events, seed_links


def flow(ident, incident, stamp, label="DoS", entity=None):
    return SecurityEvent(id=ident, incident_ref=incident, ts=stamp, layer="flow", type=label, severity="low",
                         confidence=.75, stage="none", entity=entity or EventEntity(kind="ip", value="192.0.2.4"),
                         details=RedactedDetails())


def test_recurrence_backfill_window_identity_restart_and_exact_retry(tmp_path):
    path, logger, _ = build(tmp_path)
    state = tmp_path / "v8.sqlite3"
    service = ThreatProjection(state, path, HashProvider())
    current = flow("current", "current-incident", NOW + timedelta(days=7))
    append(logger, [current, current])
    assert service.step() == 1
    initial = service.get(current.id)
    assert initial["recurrence_count"] == 0
    assert initial["score"] == 62.5
    second = flow("second", "prior-incident", NOW, "DDoS")
    append(logger, [flow("too-old", "old-incident", NOW - timedelta(microseconds=1)), second, second,
                    flow("same-incident", "prior-incident", NOW + timedelta(seconds=1)),
                    flow("same-time", "same-time-incident", current.ts),
                    flow("other-class", "other-incident", NOW, "BruteForce")])
    restarted = ThreatProjection(state, path, HashProvider())
    assert restarted.step() == 5 and restarted.step() == 0
    scored = restarted.get("current-incident")
    assert scored["recurrence_count"] == 1 and scored["score"] == 66.25
    assert [ref["incident_id"] for ref in scored["recurrence_evidence"]] == ["prior-incident"]
    assert scored["revision_id"] != initial["revision_id"]
    with restarted.write() as db:
        hashes = db.execute("SELECT revision FROM v8_threat_revision WHERE incident=? ORDER BY position",
                            ("current-incident",)).fetchall()
    assert [row[0] for row in hashes] == [initial["revision_id"], scored["revision_id"]]
    rebuilt = ThreatProjection(tmp_path / "second.sqlite3", path, HashProvider())
    while rebuilt.step(limit=1):
        pass
    assert rebuilt.get("current-incident") == scored
    with pytest.raises(ValueError, match="different scoring configuration"):
        ThreatProjection(state, path, HashProvider(), trusted_rpc=True)


def test_unknown_missing_invalid_legacy_and_replay(tmp_path):
    path, logger, _ = build(tmp_path)
    service = ThreatProjection(tmp_path / "v8.sqlite3", path, HashProvider())
    replay = EventEntity(kind="client_id", value="dataset:sample")
    unknown = flow("unknown", "unknown", NOW, "Unmapped").model_dump(mode="json")
    missing = flow("missing", "missing", NOW).model_dump(mode="json", exclude={"confidence"})
    invalid = flow("invalid", "invalid", NOW).model_dump(mode="json") | {"confidence": 2}
    for event in (unknown, missing, invalid):
        logger.accept(event["id"], event)
    append(logger, [flow("replay1", "replay1", NOW, entity=replay),
                    flow("replay2", "replay2", NOW + timedelta(seconds=1), entity=replay)])
    service.step()
    for ident, reason in (("unknown", "unsupported_class"), ("missing", "missing_confidence"),
                          ("invalid", "invalid_confidence"), ("previous", "no_v8_evidence")):
        result = service.get(ident)
        assert result["reason"] == reason and "threat_level" not in result
    assert service.get("replay2")["recurrence_status"] == "source_unavailable"
    assert service.get("replay2")["recurrence_count"] == 0


def test_worker_surfaces_journal_replacement_and_keeps_revision(tmp_path):
    path, logger, _ = build(tmp_path)
    state = tmp_path / "v8.sqlite3"
    service = ThreatProjection(state, path, HashProvider())
    append(logger, [flow("fixture", "incident", NOW)])
    service.step()
    original = service.get("incident")
    with closing(sqlite3.connect(path)) as journal, journal:
        # The database is disposable. Simulate restoring a mismatched journal.
        journal.execute("UPDATE v2_chain_events SET digest=? WHERE position=1", ("a" * 128,))
    with pytest.raises(ValueError, match="checkpoint no longer matches"):
        service.step()

    async def poll():
        task = asyncio.create_task(service.run())
        try:
            async with asyncio.timeout(2):
                while service.healthy:
                    await asyncio.sleep(.01)
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(poll())
    assert service.get("incident") == original


def test_wallet_origin_remining_and_corrections(tmp_path):
    path, logger, _ = build(tmp_path)
    service = ThreatProjection(tmp_path / "v8.sqlite3", path, HashProvider())
    actor = events("actor")[2]
    first = actor.model_copy(update={"details": actor.details.model_copy(update={"tx_hash": "0x" + "1" * 64})})
    later = first.model_copy(update={"id": "later", "ts": NOW + timedelta(seconds=9), "details": first.details.model_copy(
        update={"tx_hash": "0x" + "2" * 64})})
    replay = first.model_copy(update={"id": "remined", "ts": NOW + timedelta(seconds=4)})
    unrelated = first.model_copy(update={"id": "different-chain", "details": first.details.model_copy(
        update={"chain_ref": "78:" + CHAIN.partition(":")[2]})})
    append(logger, [first, replay, unrelated, later])
    service.step()
    assert service.get("later")["recurrence_count"] == 1
    assert service.get("remined")["recurrence_count"] == 0
    for target in (first, replay):
        orphan = target.model_copy(update={"id": f"orphan-{target.id}", "type": "wallet_observation_orphaned",
                                          "details": target.details.model_copy(update={"related_event": target.id})})
        append(logger, [orphan])
    service.step()
    assert service.get("later")["recurrence_count"] == 0
    assert service.get(first.id)["reason"] == "evidence_orphaned"
    append(logger, [orphan.model_copy(update={"id": "restored", "type": "wallet_observation_restored"})])
    service.step()
    assert service.get("later")["recurrence_count"] == 1


def test_campaign_bonus_requires_independent_live_attestations(tmp_path):
    path, logger, alerts = build(tmp_path)
    items = events("campaign")
    attested = seed_links(logger, "campaign", items)
    target = flow("target", "target", NOW + timedelta(seconds=2), "DoS", entity=items[0].entity)
    link = ScopeLink(scope="campaign", chain=CHAIN, wallet=WALLET, issuer="fixture-authority",
                     support="target-support", method="observed_request", event_id=target.id, entity=target.entity,
                     valid_from=NOW, valid_until=NOW + timedelta(seconds=50))
    logger.accept(link.support, {"kind": "scope_link_evidence", "schema_version": 1,
                                 "relationship": link.model_dump(mode="json", exclude={"support"})})
    logger.accept("target-link", {"kind": "scope_attestation", "schema_version": 1, "link": link.model_dump(mode="json")})
    correlation = Correlation(tmp_path / "campaign.sqlite3", path, CorrelationConfig(
        issuers=frozenset({"fixture-authority"}), attestations=frozenset([*attested, "target-link"]),
        revocations=frozenset({"revoked"})))
    service = ThreatProjection(tmp_path / "v8.sqlite3", path, HashProvider(), correlation=correlation, trusted_rpc=True)
    append(logger, [target, *items[:3]])
    correlation.step(NOW)
    correlation.publish(logger, alerts)
    service.step()
    assert service.get("target")["campaign_status"] == "partial"
    append(logger, [items[3]])
    correlation.step(NOW)
    correlation.publish(logger, alerts)
    service.step()
    result = service.get("target")
    assert result["campaign_status"] == "eligible" and result["score"] == 67.5
    assert len(result["campaign_evidence"]["observations"]) == 4
    assert service.get(items[0].id)["campaign_status"] == "overlapping"
    campaign_id = result["campaign_evidence"]["campaign_id"]
    assert service.get(campaign_id)["normalized"]["campaign"] == 0
    logger.accept("revoked", {"kind": "scope_revocation", "schema_version": 1,
                              "issuer": "fixture-authority", "attestation": "target-link"})
    service.step()
    assert service.get("target")["campaign_status"] == "relationship_unavailable"
    assert service.get("target")["score"] == 62.5


def test_gateway_auth_default_off_additive_view_and_legacy(tmp_path, creds):
    journal, logger, _ = build(tmp_path)
    service = ThreatProjection(tmp_path / "v8.sqlite3", journal, HashProvider())
    append(logger, [flow("fixture", "incident", NOW)])
    service.step()
    settings = Settings("monitor", "http://127.0.0.1:9", ORIGIN, frozenset(), creds)
    path = "/api/v2/incidents/incident/threat"
    off = TestClient(Gateway(settings, Evidence(RecordingLogger())).app, base_url=ORIGIN)
    assert off.get(path).status_code == 404
    client = TestClient(Gateway(settings, Evidence(RecordingLogger()), threat=service).app, base_url=ORIGIN)
    assert client.get(path).status_code == 401
    assert client.get(path, headers=bearer(creds, ("read",))).status_code == 403
    operator = bearer(creds, ("operate",))
    response = client.get(path, headers=operator)
    assert response.status_code == 200 and response.headers["Cache-Control"] == "no-store"
    assert response.json()["threat_level"] == "High"
    assert not {"risk_score", "severity", "source_ip"}.intersection(response.json())
    legacy = client.get(path.replace("/incident/", "/legacy/"), headers=operator).json()
    assert legacy["status"] == "unscored" and "threat_level" not in legacy
    assert client.get(path + "?source=secret", headers=operator).status_code == 422
    service.healthy = False
    assert client.get(path, headers=operator).status_code == 503


def test_enabled_launcher_configures_worker_and_strips_projection_settings(tmp_path, monkeypatch, creds):
    from cf_v2.gateway import launch

    journal, logger, _ = build(tmp_path)
    state = tmp_path / "v8.sqlite3"
    tls = tmp_path / "tls-fixture"
    tls.touch()
    env = {"CF_GATEWAY_PUBLIC_ORIGIN": ORIGIN, "CF_GATEWAY_PORT": "443", "CF_GATEWAY_TLS_KEY": str(tls),
           "CF_GATEWAY_TLS_CERT": str(tls), "CF_GATEWAY_EVIDENCE_DB": str(journal), "CF_V8_THREAT_DB": str(state)}
    monkeypatch.setattr(launch.os, "environ", env)
    monkeypatch.setattr(launch.Credentials, "from_environment", lambda: creds)
    monkeypatch.setattr(launch, "configured_evidence", lambda *_: Evidence(logger))
    captured = {}

    def child(command, env):
        captured["child_env"] = env
        return SimpleNamespace(poll=lambda: 0)

    monkeypatch.setattr(launch.subprocess, "Popen", child)
    monkeypatch.setattr(launch.uvicorn, "run", lambda app, **_: captured.update(app=app))
    enabled = Flags(gateway=MonitorMode.MONITOR, logging_mode=LoggingMode.SYNCHRONOUS, threat_score=Switch.ON)
    launch.run(enabled)
    assert state.is_file() and "CF_V8_THREAT_DB" not in captured["child_env"]
    with TestClient(captured["app"], base_url=ORIGIN) as client:
        assert client.get("/api/v2/incidents/legacy/threat", headers=bearer(creds, ("operate",))).status_code == 200
    with pytest.raises(ValueError, match="synchronous V2 evidence"):
        launch.run(Flags(gateway=MonitorMode.MONITOR, threat_score=Switch.ON))
    env.update(CF_V8_TRUST_RPC_JOURNAL="on", CF_V5_RPC_JSONL="fixture")
    with pytest.raises(ValueError, match="Fixture RPC telemetry"):
        launch.run(enabled)


def test_threat_flag_requires_protected_launcher(monkeypatch):
    from cf_v2.__main__ import main

    monkeypatch.setattr(os, "environ", {"V2_THREAT_SCORE": "on"})
    with pytest.raises(SystemExit, match="protected V4 gateway launcher"):
        main()
