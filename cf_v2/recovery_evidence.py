"""Role-bound evidence and the V8 recovery observation predicates."""

from dataclasses import dataclass, field
from hmac import compare_digest
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_validator

from cf_v2.canonical import canonical_bytes
from cf_v2.hash_provider import Digest, HashProvider
from cf_v2.security_event import EventModel, Reference

Millis = Annotated[int, Field(ge=0, le=253402300799999)]
Count = Annotated[int, Field(ge=0, le=2**31 - 1)]
Slot = Literal[0, 1, 2]
Detector = Literal["rpc_port_probe", "rpc_repeated_auth_failure"]
Tag = Annotated[str, StringConstraints(min_length=66, max_length=140, pattern=r"^[a-z0-9_]+:[a-f0-9]+$")]
Signature = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{128}$")]
Role = Literal["remediation", "sensor", "mitigation", "health", "recurrence", "host_baseline",
               "host_observer", "host_reviewer", "host_change_control"]
COVERAGE_MS = 5_000


def validate_digest(value):
    algorithm, _, encoded = value.partition(":")
    Digest(algorithm, encoded)
    return value


class Target(EventModel):
    scope: Reference
    incident: Reference
    action: Reference
    subject: Reference
    destination: Reference
    detector: Detector


class EvidenceRecord(EventModel):
    schema_version: Literal[1] = 1
    issuer: Reference
    observed_ms: Millis
    evidence: Tag
    signature: Signature

    @field_validator("evidence")
    @classmethod
    def valid_digest(cls, value):
        return validate_digest(value)

    def signing_bytes(self):
        return canonical_bytes(["chainforensics.v8.evidence", self.model_dump(mode="json", exclude={"signature"})])


class Remediation(EvidenceRecord):
    kind: Literal["recovery_remediation"] = "recovery_remediation"
    target: Target
    policy: Reference
    v1_event_hash: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")] | None = None


class SlotEvidence(EvidenceRecord):
    target: Target
    slot: Slot


class Sensor(SlotEvidence):
    kind: Literal["recovery_sensor"] = "recovery_sensor"
    interval_start_ms: Millis
    coverage: Literal["complete", "incomplete"]
    first_sequence: Millis
    last_sequence: Millis
    samples: Count
    gaps: Count
    drops: Count
    scope_complete: bool
    attempted_upstream: Count
    rejected_at_boundary: Count
    accepted_downstream: Count
    unclassified: Count


class Mitigation(SlotEvidence):
    kind: Literal["recovery_mitigation"] = "recovery_mitigation"
    policy: Reference
    status: Literal["active_effective", "absent", "ineffective", "inconclusive"]
    effective_from_ms: Millis | None = None
    verified_through_ms: Millis | None = None


class Health(SlotEvidence):
    kind: Literal["recovery_health"] = "recovery_health"
    result: Literal["healthy", "unhealthy", "inconclusive"]


class Recurrence(EvidenceRecord):
    kind: Literal["recovery_recurrence"] = "recovery_recurrence"
    target: Target
    origin: Tag

    @field_validator("origin")
    @classmethod
    def valid_origin(cls, value):
        return validate_digest(value)


class Observation(EventModel):
    sensor: Sensor
    mitigation: Mitigation
    health: Health


@dataclass(frozen=True, slots=True)
class Enrollment:
    issuer: str
    role: Role
    scope: str
    destination: str
    key: bytes = field(repr=False)
    valid_from_ms: int
    valid_until_ms: int
    revoked_ms: int | None = None

    def __post_init__(self):
        if type(self.key) is not bytes or len(self.key) < 64 or self.valid_from_ms >= self.valid_until_ms:
            raise ValueError("Invalid evidence producer enrollment")


class EvidenceAuthority:
    def __init__(self, enrollments):
        records = tuple(enrollments)
        self._records = {(item.issuer, item.role, item.scope, item.destination): item for item in records}
        keys = {item.issuer: item.key for item in records}
        if (len(self._records) != len(records) or len(set(keys.values())) != len(keys)
                or any(item.key != keys[item.issuer] for item in records)):
            raise ValueError("Evidence producer enrollment must have unique identities and independent keys")

    def verify(self, record, role, scope, destination, now):
        enrolled = self._records.get((record.issuer, role, scope, destination))
        if (enrolled is None or not enrolled.valid_from_ms <= record.observed_ms <= now < enrolled.valid_until_ms
                or enrolled.revoked_ms is not None and now >= enrolled.revoked_ms):
            return False
        expected = HashProvider.gateway_mac(enrolled.key, record.signing_bytes())
        return compare_digest(expected, bytes.fromhex(record.signature))


def evaluate_observation(admission, slot, opened, closed, now, observation, authority, *, fresh_from=None):
    """Return a conclusive verdict only for a complete, authenticated evidence bundle."""
    if observation is None:
        return None, "observation_unavailable"
    sensor, mitigation, health = observation.sensor, observation.mitigation, observation.health
    target = admission.target
    records = (sensor, mitigation, health)
    if (len({item.issuer for item in records}) != 3 or len({item.evidence for item in records}) != 3
            or any(item.target != target or item.slot != slot for item in records)):
        return None, "incorrect_evidence_binding"
    if not all(authority.verify(item, role, target.scope, target.destination, now)
               for item, role in zip(records, ("sensor", "mitigation", "health"))):
        return None, "unauthorized_evidence"
    end = sensor.observed_ms
    if (not opened <= sensor.interval_start_ms == end - COVERAGE_MS <= end <= now <= closed
            or not all(sensor.interval_start_ms <= item.observed_ms <= now for item in records)):
        return None, "evidence_outside_slot"
    if fresh_from is not None and end < fresh_from:
        return None, "stale_observation"
    if (sensor.coverage != "complete" or not sensor.scope_complete or sensor.gaps or sensor.drops or not sensor.samples
            or sensor.last_sequence - sensor.first_sequence + 1 != sensor.samples or sensor.unclassified):
        return None, "incomplete_sensor_coverage"
    if mitigation.policy != admission.policy:
        return None, "incorrect_mitigation_policy"
    if sensor.accepted_downstream or mitigation.status in ("absent", "ineffective") and mitigation.observed_ms >= end:
        return "fail", "verified_mitigation_failure"
    if (mitigation.status != "active_effective" or mitigation.effective_from_ms is None
            or mitigation.verified_through_ms is None
            or not admission.observed_ms <= mitigation.effective_from_ms <= sensor.interval_start_ms
            or not end <= mitigation.verified_through_ms <= mitigation.observed_ms):
        return None, "positive_mitigation_evidence_missing"
    if health.result != "healthy":
        return None, "legitimate_service_health_unavailable"
    # The earlier RPC-auth pass predicate required zero matching failures.
    # An authenticated rejection alone is neither a pass nor a failure.
    if target.detector == "rpc_repeated_auth_failure" and sensor.rejected_at_boundary:
        return None, "rejected_activity_requires_review"
    return "pass", "verified_effective_remediation"
