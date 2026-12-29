from dataclasses import replace

import pytest
from pydantic import ValidationError

from cf_v2.hash_provider import HashProvider
from cf_v2.host_integrity import Asset, Baseline, ChangeControl, Comparison, Measurement, assess_fixture
from cf_v2.recovery_evidence import (Enrollment, EvidenceAuthority, Health, Mitigation, Observation, Remediation,
                                    Sensor, Target, evaluate_observation)
from cf_v2.threat_score import calculate

T0 = 100_000
DESTINATION = "fixture-service"
SCOPE = "fixture-deployment"
ASSET = Asset(scope=SCOPE, host="fixture-host", asset=DESTINATION)
ROLES = ("remediation", "sensor", "mitigation", "health", "recurrence", "host_baseline", "host_observer",
         "host_reviewer", "host_change_control")
KEYS = {role: bytes([index + 1]) * 64 for index, role in enumerate(ROLES)}


def tag(*parts):
    digest, _ = HashProvider().evidence(["fixture", *parts])
    return f"{digest.algorithm.value}:{digest.hex}"


def setting(role):
    destination = ASSET.enrollment_destination() if role.startswith("host_") else DESTINATION
    return Enrollment(role, role, SCOPE, destination, KEYS[role], 0, T0 + 100_000)


def authority(*, overrides=None):
    overrides = overrides or {}
    return EvidenceAuthority(replace(setting(role), **overrides.get(role, {})) for role in ROLES)


def signed(model, role, **fields):
    record = model(issuer=role, signature="0" * 128, **fields)
    mac = HashProvider.gateway_mac(KEYS[role], record.signing_bytes()).hex()
    return model.model_validate(record.model_dump() | {"signature": mac})


def action(*, detector="rpc_port_probe", incident="incident", action_id="action", v1_event_hash=None):
    target = Target(scope=SCOPE, incident=incident, action=action_id, subject="fixture-subject",
                    destination=DESTINATION, detector=detector)
    return signed(Remediation, "remediation", target=target, policy="fixture-policy", observed_ms=T0,
                  evidence=tag("admission", incident, action_id), v1_event_hash=v1_event_hash)


def bundle(remediation, number, at, *, fail=False, sensor=None, mitigation=None, health=None, serial=0):
    common = {"target": remediation.target, "slot": number, "observed_ms": at}
    traffic = dict(interval_start_ms=at - 5_000, coverage="complete", first_sequence=1, last_sequence=5,
                   samples=5, gaps=0, drops=0, scope_complete=True, attempted_upstream=0,
                   rejected_at_boundary=0, accepted_downstream=0, unclassified=0)
    guard = dict(policy=remediation.policy, status="ineffective" if fail else "active_effective", effective_from_ms=T0,
                 verified_through_ms=at)
    return Observation(sensor=signed(Sensor, "sensor", evidence=tag("sensor", number, serial), **(common | traffic | (sensor or {}))),
                       mitigation=signed(Mitigation, "mitigation", evidence=tag("mitigation", number, serial),
                                         **(common | guard | (mitigation or {}))),
                       health=signed(Health, "health", evidence=tag("health", number, serial),
                                     **(common | {"result": "healthy"} | (health or {}))))


@pytest.mark.parametrize(("sensor", "mitigation", "health", "verdict", "reason"), [
    ({}, {}, {}, "pass", "verified_effective_remediation"),
    ({"attempted_upstream": 2, "rejected_at_boundary": 2}, {}, {}, "pass", "verified_effective_remediation"),
    ({"accepted_downstream": 1}, {}, {}, "fail", "verified_mitigation_failure"),
    ({}, {"status": "absent"}, {}, "fail", "verified_mitigation_failure"),
    ({}, {"status": "inconclusive"}, {}, None, "positive_mitigation_evidence_missing"),
    ({}, {"effective_from_ms": T0 + 1}, {}, None, "positive_mitigation_evidence_missing"),
    ({}, {"verified_through_ms": T0 + 4_999}, {}, None, "positive_mitigation_evidence_missing"),
    ({}, {}, {"result": "unhealthy"}, None, "legitimate_service_health_unavailable"),
    ({"gaps": 1}, {"status": "absent"}, {}, None, "incomplete_sensor_coverage"),
    ({"coverage": "incomplete"}, {}, {}, None, "incomplete_sensor_coverage"),
    ({"scope_complete": False}, {}, {}, None, "incomplete_sensor_coverage"),
    ({"last_sequence": 7}, {}, {}, None, "incomplete_sensor_coverage"),
    ({"drops": 1}, {}, {}, None, "incomplete_sensor_coverage"),
    ({"unclassified": 1}, {}, {}, None, "incomplete_sensor_coverage"),
    ({"interval_start_ms": T0 + 1}, {}, {}, None, "evidence_outside_slot"),
    ({}, {"policy": "unrelated"}, {}, None, "incorrect_mitigation_policy"),
    ({}, {}, {"slot": 2}, None, "incorrect_evidence_binding"),
])
def test_required_recovery_evidence(sensor, mitigation, health, verdict, reason):
    admission = action()
    recorded = bundle(admission, 0, T0 + 5_000, sensor=sensor, mitigation=mitigation, health=health)
    assert evaluate_observation(admission, 0, T0, T0 + 15_000, T0 + 5_000, recorded, authority()) == (verdict, reason)


def test_authentication_timestamp_binding_and_rpc_rejections():
    admission = action(detector="rpc_repeated_auth_failure")
    at = T0 + 5_000
    recorded = bundle(admission, 0, at, sensor={"attempted_upstream": 1, "rejected_at_boundary": 1})
    def evaluate(evidence, auth=None, now=at):
        return evaluate_observation(admission, 0, T0, T0 + 15_000, now, evidence, auth or authority())
    assert evaluate(recorded) == (None, "rejected_activity_requires_review")
    assert evaluate(recorded, now=at - 1) == (None, "unauthorized_evidence")
    assert evaluate(recorded, authority(overrides={"health": {"revoked_ms": at}})) == (None, "unauthorized_evidence")
    assert evaluate(recorded.model_copy(update={"sensor": recorded.sensor.model_copy(update={"signature": "1" * 128})})) == (
        None, "unauthorized_evidence")
    assert evaluate(recorded.model_copy(update={"health": recorded.health.model_copy(update={"issuer": "unknown"})})) == (
        None, "unauthorized_evidence")
    assert evaluate(None) == (None, "observation_unavailable")
    assert evaluate_observation(admission, 0, T0, T0 + 15_000, at + 3_000, recorded, authority(), fresh_from=at + 1) == (
        None, "stale_observation")
    with pytest.raises(ValidationError):
        action(detector="DoS")
    with pytest.raises(ValueError, match="independent keys"):
        EvidenceAuthority([setting("sensor"), replace(setting("health"), key=KEYS["sensor"])])


def host_bundle(*, verdict="mismatch", decision="no_authorized_change", match=False):
    asset = ASSET
    baseline = signed(Baseline, "host_baseline", asset=asset, observed_ms=T0, evidence=tag("baseline"),
                      measured_digest=tag("baseline-bytes"))
    observation = signed(Measurement, "host_observer", asset=asset, observed_ms=T0 + 1, evidence=tag("observation"),
                         measured_digest=baseline.measured_digest if match else tag("observed-bytes"), collection_run="fixture")
    change = signed(ChangeControl, "host_change_control", asset=asset, observed_ms=T0 + 2, evidence=tag("changes"),
                    measurement=observation.evidence, decision=decision)
    comparison = signed(Comparison, "host_reviewer", asset=asset, observed_ms=T0 + 3, evidence=tag("review"),
                        collection_run=observation.collection_run, baseline=baseline.evidence, measurement=observation.evidence,
                        change_control=change.evidence, baseline_digest=baseline.measured_digest,
                        observed_digest=observation.measured_digest, verdict=verdict)
    return baseline, observation, change, comparison


def test_host_fixture_scoring_is_unavailable_to_general_event_scoring():
    result = assess_fixture(authority(), *host_bundle(), T0 + 3)
    assert result["fixture"] and result["base_severity"] == 95 and result["threat_level"] == "Critical"
    assert calculate("host", "host_integrity_observation", 1)["reason"] == "unsupported_class"
    assert assess_fixture(authority(), *host_bundle(verdict="match", match=True), T0 + 3)["status"] == "unscored"
    for decision in ("authorized_change", "unavailable"):
        assert assess_fixture(authority(), *host_bundle(decision=decision), T0 + 3)["status"] == "unscored"
    with pytest.raises(ValueError, match="Unauthorized"):
        assess_fixture(authority(overrides={"host_observer": {"revoked_ms": T0 + 2}}), *host_bundle(), T0 + 3)
    with pytest.raises(ValueError, match="does not match the measurements"):
        assess_fixture(authority(), *host_bundle(verdict="match"), T0 + 3)
