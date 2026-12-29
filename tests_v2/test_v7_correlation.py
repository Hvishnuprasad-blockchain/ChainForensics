"""V7 campaign qualification fixtures with disposable evidence and explicit links."""

from datetime import datetime, timedelta, timezone

import pytest

from cf_v2.alerts import AlertConfig, AlertStore
from cf_v2.correlation import Correlation, CorrelationConfig, ScopeLink
from cf_v2.hash_provider import HashProvider
from cf_v2.logging_strategy import EvidenceLogger, Synchronous
from cf_v2.migration import migrate_up
from cf_v2.security_event import EventEntity, RedactedDetails, SecurityEvent
from tests_v2.test_logging_strategy import Ledger

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
CHAIN = "77:0x" + "a" * 64
WALLET = "0x" + "b" * 40
BLOCK = "0x" + "c" * 64
IP = EventEntity(kind="ip", value="192.0.2.10")
TYPES = ("rpc_port_probe", "rpc_privileged_namespace", "wallet_unexpected_operator_tx_possible_key_compromise",
         "wallet_unexpected_balance_drop")


def events(case, start=NOW, chain=CHAIN):
    return tuple(SecurityEvent(
        id=f"{case}-{index}", ts=start + timedelta(seconds=index + 1), layer="rpc" if index < 2 else "wallet",
        entity=IP if index < 2 else EventEntity(kind="address", value=WALLET), type=label,
        severity=("medium", "high", "critical", "high")[index], stage="none",
        confidence=(.6, 1., 1., 1.)[index], incident_ref=None,
        details=RedactedDetails(chain_ref=chain, block_hash=BLOCK) if index >= 2 else RedactedDetails(),
    ) for index, label in enumerate(TYPES))


def seed_links(logger, case, items, *, no_access=False, conflicting=False, expired=False):
    ids = []
    start = items[0].ts - timedelta(seconds=1)
    end = start + timedelta(seconds=1 if expired else 55)
    bindings = [(None, case), (items[0], case)]
    if not no_access:
        bindings.append((items[1], case))
    if conflicting:
        bindings.append((items[1], case + "-different"))
    for index, (event, scope) in enumerate(bindings):
        ident = f"{case}-link-{index}"
        link = ScopeLink(scope=scope, chain=CHAIN, wallet=WALLET, issuer="fixture-authority",
                         support=ident + "-support", method="observed_request" if event else "operator_registration",
                         event_id=event.id if event else None, entity=event.entity if event else None,
                         valid_from=start, valid_until=end)
        logger.accept(link.support, {"kind": "scope_link_evidence", "schema_version": 1,
                                     "relationship": link.model_dump(mode="json", exclude={"support"})})
        logger.accept(ident, {"kind": "scope_attestation", "schema_version": 1,
                              "link": link.model_dump(mode="json")})
        ids.append(ident)
    return ids


def build(tmp, logger_clock=lambda: int((NOW + timedelta(seconds=5)).timestamp()) * 10**9):
    path = tmp / "evidence.sqlite3"
    provider = HashProvider()
    migrate_up(path, provider)
    store = AlertStore(tmp / "alerts.sqlite3", AlertConfig(), ("telegram", "smtp"))
    return path, EvidenceLogger(path, provider, Ledger(), Synchronous(), clock_ns=logger_clock), store


def setup_engine(tmp, case, options=None, **overrides):
    path, logger, store = build(tmp)
    items = events(case)
    attestations = seed_links(logger, case, items, **(options or {}))
    config = CorrelationConfig(issuers=frozenset({"fixture-authority"}), attestations=frozenset(attestations), **overrides)
    return Correlation(tmp / "state.sqlite3", path, config), logger, store, items


def append(logger, items):
    for item in items:
        logger.accept(item.id, item.model_dump(mode="json"))


def test_campaign_replay_escalation_and_restart(tmp_path):
    engine, logger, store, items = setup_engine(tmp_path, "ordered")
    append(logger, [items[2], items[0], items[1], items[1]])
    engine.step(NOW)
    engine.publish(logger, store)
    partial, = store.snapshot()
    assert (partial.campaign_status, partial.severity, partial.count) == ("partial", "high", 3)
    restarted = Correlation(tmp_path / "state.sqlite3", tmp_path / "evidence.sqlite3", engine.config)
    append(logger, [items[3]])
    restarted.step(NOW)
    restarted.publish(logger, store)
    restarted.publish(logger, store)
    complete, = store.snapshot()
    assert complete.id == partial.id and complete.campaign_status == "complete"
    assert complete.severity == "critical" and complete.count == 4 and complete.channels["smtp"] == "queued"
    with restarted.write() as db:
        from cf_v2.correlation import CampaignIncident

        states = [CampaignIncident.model_validate_json(row[0])
                  for row in db.execute("SELECT payload FROM campaign_revision ORDER BY rowid")]
    assert [state.confidence for state in states] == [.54, .6]
    assert states[-1].constituent_ids == tuple(item.id for item in items)
    assert states[-1].stages == ("recon", "access", "execution", "impact")
    assert states[-1].observations[0].relationship_confidence == .8
    assert states[-1].observations[0].evidence_digest.startswith("sha512:")


@pytest.mark.parametrize(("options", "metric"), [
    ({"no_access": True}, "missing_link"), ({"conflicting": True}, "ambiguous_link"),
    ({"expired": True}, "missing_link"),
])
def test_shared_ip_never_supplies_missing_conflicting_or_expired_link(tmp_path, options, metric):
    engine, logger, store, items = setup_engine(tmp_path, "negative", options)
    append(logger, items)
    engine.step(NOW)
    engine.publish(logger, store)
    assert store.snapshot() == []
    assert engine.stats()[2][metric] >= 1


def test_window_stages_and_chain_boundaries(tmp_path):
    engine, logger, store, items = setup_engine(tmp_path, "chain")
    other = items[2].model_copy(update={"details": items[2].details.model_copy(
        update={"chain_ref": "78:" + CHAIN.partition(":")[2]})})
    append(logger, [items[0], items[1], other, items[3]])
    engine.step(NOW)
    engine.publish(logger, store)
    assert store.snapshot() == []


def test_campaign_corrects_orphan_and_restoration(tmp_path):
    engine, logger, store, items = setup_engine(tmp_path, "orphan")
    append(logger, items)
    engine.step(NOW)
    engine.publish(logger, store)
    original, = store.snapshot()
    for expected, name in (("retracted", "orphaned"), ("complete", "restored")):
        correction = items[2].model_copy(update={
            "id": name, "type": f"wallet_observation_{name}",
            "details": items[2].details.model_copy(update={"related_event": items[2].id}),
        })
        append(logger, [correction])
        engine.step(NOW)
        engine.publish(logger, store)
        revised, = store.snapshot()
        assert revised.id == original.id and revised.campaign_status == expected
    engine.step(NOW + timedelta(hours=1))
    engine.publish(logger, store)
    assert store.snapshot()[0].campaign_status == "closed"


def test_late_explicit_attestations_resolve_retained_observations(tmp_path):
    path, logger, alerts = build(tmp_path)
    items = events("later")
    ids = frozenset(f"later-link-{index}" for index in range(3))
    engine = Correlation(tmp_path / "state.sqlite3", path,
                         CorrelationConfig(issuers=frozenset({"fixture-authority"}), attestations=ids))
    append(logger, items)
    engine.step(NOW)
    engine.publish(logger, alerts)
    assert alerts.snapshot() == []
    seed_links(logger, "later", items)
    engine.step(NOW)
    engine.publish(logger, alerts)
    assert alerts.snapshot()[0].campaign_status == "complete"


def test_revocation_retracts_and_configuration_conflict_fails_closed(tmp_path):
    path, logger, store = build(tmp_path)
    items = events("revoked")
    ids = seed_links(logger, "revoked", items)
    config = CorrelationConfig(issuers=frozenset({"fixture-authority"}), attestations=frozenset(ids),
                               revocations=frozenset({"reviewed-revocation"}))
    state = tmp_path / "revoke.sqlite3"
    engine = Correlation(state, path, config)
    append(logger, items)
    engine.step(NOW)
    engine.publish(logger, store)
    assert store.snapshot()[0].campaign_status == "complete"
    logger.accept("reviewed-revocation", {"schema_version": 1, "kind": "scope_revocation",
                                          "issuer": "fixture-authority", "attestation": ids[2]})
    engine.step(NOW)
    engine.publish(logger, store)
    assert store.snapshot()[0].campaign_status == "retracted"
    with pytest.raises(ValueError, match="policy changed"):
        Correlation(state, path, config.model_copy(update={"window_seconds": 60}))


def test_malformed_unsupported_and_ineligible_records_are_counted(tmp_path):
    path, logger, _ = build(tmp_path)
    engine = Correlation(tmp_path / "metric.sqlite3", path, CorrelationConfig())
    item = events("schema-test")[0].model_dump(mode="json")
    logger.accept("malformed", {"layer": "wallet"})
    logger.accept("version", item | {"schema_version": 99})
    logger.accept(item["id"], item | {"layer": "health"})
    logger.accept("ordinary", {"version": 1})
    engine.step(NOW)
    metrics = engine.stats()[2]
    assert metrics == {"malformed_record": 1, "unsupported_version": 1, "ineligible_event": 1, "ineligible_record": 1}


def test_link_validity_and_proof_format_validation():
    from pydantic import ValidationError

    scope = dict(scope="case", chain=CHAIN, wallet=WALLET, method="observed_request", event_id="observation",
                 entity=IP, issuer="fixture", support="proof", valid_from=NOW, valid_until=NOW + timedelta(seconds=30))
    for mutation in (
        {"valid_until": NOW}, {"valid_until": NOW + timedelta(seconds=90)}, {"event_id": None},
        {"entity": EventEntity(kind="client_id", value="redacted")}, {"method": "authenticated_principal"},
    ):
        with pytest.raises(ValidationError):
            ScopeLink(**(scope | mutation))
