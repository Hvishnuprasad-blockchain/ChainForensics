from copy import deepcopy
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from cf_v2.security_event import SecurityEvent
from cf_v2.v1_event_adapter import adapt_v1_event
from chainforensics.event_builder import build_forensic_event


@pytest.fixture
def event():
    return {
        "id": "event-001",
        "ts": "2026-12-27T09:00:00+05:30",
        "layer": "flow",
        "entity": {"kind": "ip", "value": "2001:0db8::1"},
        "type": "PortScan",
        "severity": "medium",
        "confidence": 0.8,
        "stage": "recon",
        "details": {"source_port": 443},
        "incident_ref": None,
    }


def test_security_event_validates_and_round_trips(event):
    result = SecurityEvent.model_validate(event)
    assert result.ts == datetime(2026, 12, 27, 3, 30, tzinfo=timezone.utc)
    assert result.entity.value == "2001:db8::1"
    assert SecurityEvent.model_validate_json(result.model_dump_json()) == result
    assert "ts" in SecurityEvent.model_json_schema()["required"]
    with pytest.raises(ValidationError, match="frozen"):
        result.type = "Other"


@pytest.mark.parametrize(
    "field", ["id", "ts", "layer", "entity", "type", "severity", "confidence", "stage", "details", "incident_ref"],
)
def test_required_fields(event, field):
    del event[field]
    with pytest.raises(ValidationError, match=field):
        SecurityEvent.model_validate(event)


@pytest.mark.parametrize(("field", "value"), [
    ("id", "e" * 256),
    ("id", "e\n"),
    ("type", "a" * 101),
    ("type", "a\t"),
    ("type", "a\u202e"),
    ("incident_ref", "a\x00"),
    ("incident_ref", "a" * 256),
    ("ts", "x" * 65),
    ("ts", "2026-12-27T03:30:00Z\n"),
    ("ts", "2026-12-27T03:30:00"),
    ("ts", "not-a-date"),
    ("ts", "0001-01-01T00:00:00+23:00"),
    ("ts", 1798361400),
    ("entity", {"kind": "ip", "value": "no-address"}),
    ("entity", {"kind": "ip", "value": "fe80::1%eth0"}),
    ("entity", {"kind": "address", "value": "a\x7f"}),
    ("entity", {"kind": "client_id", "value": "a" * 256}),
    ("entity", {"kind": "session", "value": "a"}),
    ("confidence", True),
    ("confidence", float("nan")),
    ("confidence", 1.1),
    ("confidence", "0.8"),
    ("layer", "other"),
    ("stage", "other"),
    ("severity", "other"),
    ("details", {"destination_port": 65536}),
    ("details", {"source_port": "443"}),
    ("details", {"raw_payload": "private"}),
    ("unrecognized", "value"),
])
def test_invalid_fields(event, field, value):
    event[field] = value
    with pytest.raises(ValidationError, match=field):
        SecurityEvent.model_validate(event)


@pytest.mark.parametrize(("label", "severity", "stage"), [
    ("PortScan", "medium", "recon"),
    ("DDoS", "high", "impact"),
    ("BENIGN", "info", "none"),
    ("v1-unclassified", "unknown", "none"),
])
def test_v1_adapter_maps_without_mutating(label, severity, stage):
    original = build_forensic_event(
        flow_id="e2e-flow-001",
        timestamp="2026-09-30T12:00:00Z",
        src_ip="192.0.2.10",
        src_port=443,
        dst_ip="198.51.100.10",
        dst_port=12345,
        attack_type=label,
        confidence=0.95,
        raw_features={"private": {"payload": [1, 2, 3]}},
    )
    snapshot = deepcopy(original)
    result = adapt_v1_event(original, incident_ref="incident-001")
    assert original == snapshot
    assert result.model_dump(mode="json") == {
        "id": "e2e-flow-001",
        "ts": "2026-09-30T12:00:00Z",
        "layer": "flow",
        "entity": {"kind": "ip", "value": "192.0.2.10"},
        "type": label,
        "severity": severity,
        "confidence": 0.95,
        "stage": stage,
        "details": {"source_port": 443, "destination_port": 12345},
        "incident_ref": "incident-001",
    }
    original["source"]["port"] = 99
    assert result.details.source_port == 443


def test_v1_adapter_rejects_incomplete_input():
    with pytest.raises(ValueError, match="source and destination"):
        adapt_v1_event({"source": {}})
    with pytest.raises(ValidationError, match="id"):
        adapt_v1_event({"source": {}, "destination": {}})
