"""Read-only normalization of frozen v1 forensic event dictionaries."""

from collections.abc import Mapping

from .security_event import SecurityEvent, Severity, Stage

CLASSIFICATION: dict[str, tuple[Severity, Stage]] = {
    "benign": ("info", "none"),
    "portscan": ("medium", "recon"),
    "bruteforce": ("high", "access"),
    "dos": ("high", "impact"),
    "ddos": ("high", "impact"),
    "webattack": ("high", "none"),
    "sqlinjection": ("high", "none"),
    "infiltration": ("high", "none"),
    "bot": ("high", "none"),
}


def adapt_v1_event(event: Mapping[str, object], *, incident_ref: str | None = None) -> SecurityEvent:
    """Project a v1 builder result into the v2 schema without writes or I/O."""
    source = event.get("source")
    destination = event.get("destination")
    if not isinstance(source, Mapping) or not isinstance(destination, Mapping):
        raise ValueError("V1 event requires source and destination mappings")

    label = event.get("attack_type")
    severity, stage = (
        CLASSIFICATION.get(label.casefold(), ("unknown", "none"))
        if isinstance(label, str) else ("unknown", "none")
    )
    return SecurityEvent.model_validate({
        "id": event.get("flow_id"),
        "ts": event.get("timestamp"),
        "layer": "flow",
        "entity": {"kind": "ip", "value": source.get("ip")},
        "type": label,
        "severity": severity,
        "confidence": event.get("confidence"),
        "stage": stage,
        "details": {"source_port": source.get("port"), "destination_port": destination.get("port")},
        "incident_ref": incident_ref,
    })
