"""Validate enrolled host integrity attestations independently of live scoring."""

from typing import Literal

from pydantic import field_validator

from cf_v2.canonical import canonical_bytes
from cf_v2.recovery_evidence import EvidenceRecord, Tag, validate_digest
from cf_v2.security_event import EventModel, Reference
from cf_v2.threat_score import _calculate


class Asset(EventModel):
    scope: Reference
    host: Reference
    asset: Reference

    def enrollment_destination(self):
        return canonical_bytes([self.host, self.asset]).decode()


class HostRecord(EvidenceRecord):
    asset: Asset
    measured_digest: Tag

    @field_validator("measured_digest")
    @classmethod
    def valid_measurement(cls, value):
        return validate_digest(value)


class Baseline(HostRecord):
    kind: Literal["host_integrity_baseline"] = "host_integrity_baseline"


class Measurement(HostRecord):
    kind: Literal["host_integrity_measurement"] = "host_integrity_measurement"
    collection_run: Reference


class ChangeControl(EvidenceRecord):
    kind: Literal["host_integrity_change_control"] = "host_integrity_change_control"
    asset: Asset
    measurement: Tag
    decision: Literal["authorized_change", "no_authorized_change", "unavailable"]


class Comparison(EvidenceRecord):
    kind: Literal["host_integrity_observation"] = "host_integrity_observation"
    asset: Asset
    collection_run: Reference
    baseline: Tag
    measurement: Tag
    change_control: Tag
    baseline_digest: Tag
    observed_digest: Tag
    verdict: Literal["match", "mismatch", "inconclusive"]


class HostJournalObservation(EventModel):
    """Atomic journal envelope for four independently authenticated records."""

    kind: Literal["host_integrity_observation"]
    schema_version: Literal[1]
    baseline: Baseline
    measurement: Measurement
    change_control: ChangeControl
    comparison: Comparison


def assess_fixture(authority, baseline, measurement, change, comparison, now):
    """Evaluate an isolated enrolled fixture bundle."""
    asset = comparison.asset
    records = (baseline, measurement, change, comparison)
    roles = ("host_baseline", "host_observer", "host_change_control", "host_reviewer")
    if (len({record.issuer for record in records}) != 4 or len({record.evidence for record in records}) != 4
            or any(record.asset != asset for record in records)
            or not all(authority.verify(record, role, asset.scope, asset.enrollment_destination(), now)
                       for record, role in zip(records, roles))):
        raise ValueError("Unauthorized or inconsistent host integrity evidence")
    if (not baseline.observed_ms <= measurement.observed_ms <= change.observed_ms <= comparison.observed_ms
            or comparison.collection_run != measurement.collection_run or change.measurement != measurement.evidence
            or (comparison.baseline, comparison.measurement, comparison.change_control)
            != (baseline.evidence, measurement.evidence, change.evidence)
            or (comparison.baseline_digest, comparison.observed_digest)
            != (baseline.measured_digest, measurement.measured_digest)
            or baseline.measured_digest.partition(":")[0] != measurement.measured_digest.partition(":")[0]):
        raise ValueError("Host integrity evidence does not match the attestation")
    different = baseline.measured_digest != measurement.measured_digest
    if comparison.verdict != "inconclusive" and (comparison.verdict == "mismatch") != different:
        raise ValueError("Host integrity verdict does not match the measurements")
    if comparison.verdict != "mismatch" or change.decision != "no_authorized_change":
        return {"status": "unscored", "reason": "unconfirmed_host_tamper"}
    score = _calculate("host", comparison.kind, 1, ("host_tamper", 95), 0, "source_unavailable", "unavailable")
    return score | {"fixture": True, "evidence": [record.evidence for record in records]}
