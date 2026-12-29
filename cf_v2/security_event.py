"""Validated transport model for security events."""

from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationInfo,
    field_validator,
)

Layer = Literal["flow", "rpc", "gateway", "wallet", "firewall", "host", "health"]
Severity = Literal["unknown", "info", "low", "medium", "high", "critical"]
Stage = Literal["recon", "access", "execution", "impact", "none"]
Reference = Annotated[str, StringConstraints(min_length=1, max_length=255, pattern=r"^[!-~]+$")]
EventType = Annotated[str, StringConstraints(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9_. -]*$")]
Port = Annotated[int, Field(ge=0, le=65535)]


def utc_timestamp(value: object) -> datetime:
    if isinstance(value, str) and 1 <= len(value) <= 64 and all("!" <= char <= "~" for char in value):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            raise ValueError("Timestamp must be ISO 8601 with an offset") from None
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("Timestamp must include a timezone offset")
    try:
        return value.astimezone(timezone.utc)
    except OverflowError:
        raise ValueError("Timestamp is outside the supported UTC range") from None


Timestamp = Annotated[AwareDatetime, BeforeValidator(utc_timestamp, json_schema_input_type=AwareDatetime)]


class EventModel(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)


class EventEntity(EventModel):
    kind: Literal["ip", "address", "client_id", "chat_id"]
    value: Reference

    @field_validator("value")
    @classmethod
    def validate_ip(cls, value: str, info: ValidationInfo) -> str:
        if info.data.get("kind") != "ip":
            return value
        if "%" in value:
            raise ValueError("IP entity must omit its local scope identifier")
        try:
            return str(ip_address(value))
        except ValueError:
            raise ValueError("IP entity must be an IPv4 or IPv6 address") from None


class RedactedDetails(EventModel):
    """Allowlisted metadata. Raw payloads, secrets, and free-text fields are forbidden."""

    source_port: Port | None = None
    destination_port: Port | None = None
    gateway_mode: Literal["monitor", "enforce"] | None = Field(default=None, exclude_if=lambda value: value is None)
    route_template: Reference | None = Field(default=None, exclude_if=lambda value: value is None)
    request_method: Literal["GET", "HEAD", "POST", "OPTIONS", "OTHER"] | None = Field(
        default=None, exclude_if=lambda value: value is None)
    transport: Literal["http", "sse", "ws"] | None = Field(default=None, exclude_if=lambda value: value is None)
    chain_ref: Reference | None = Field(default=None, exclude_if=lambda value: value is None)
    block_number: Annotated[int, Field(ge=0)] | None = Field(default=None, exclude_if=lambda value: value is None)
    block_hash: Reference | None = Field(default=None, exclude_if=lambda value: value is None)
    tx_hash: Reference | None = Field(default=None, exclude_if=lambda value: value is None)
    event_position: Annotated[int, Field(ge=0)] | None = Field(default=None, exclude_if=lambda value: value is None)
    counterparty: Reference | None = Field(default=None, exclude_if=lambda value: value is None)
    reference_address: Reference | None = Field(default=None, exclude_if=lambda value: value is None)
    asset: Reference | None = Field(default=None, exclude_if=lambda value: value is None)
    amount_base_units: Annotated[int, Field(ge=0)] | None = Field(default=None, exclude_if=lambda value: value is None)
    token_decimals: Annotated[int, Field(ge=0, le=255)] | None = Field(default=None, exclude_if=lambda value: value is None)
    nonce: Annotated[int, Field(ge=0)] | None = Field(default=None, exclude_if=lambda value: value is None)
    related_event: Reference | None = Field(default=None, exclude_if=lambda value: value is None)
    wallet_context: Reference | None = Field(default=None, exclude_if=lambda value: value is None)


class SecurityEvent(EventModel):
    id: Reference
    ts: Timestamp
    layer: Layer
    entity: EventEntity
    type: EventType
    severity: Severity
    confidence: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
    stage: Stage
    details: RedactedDetails
    incident_ref: Reference | None
