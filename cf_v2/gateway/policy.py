"""The gateway route table and bounded request inspection."""

import re
from collections import Counter
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import parse_qsl

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from cf_v2.canonical import parse_json


@dataclass(frozen=True)
class Route:
    path: str
    methods: tuple[str, ...] = ("GET",)
    permission: str | None = None
    schema: str | None = None
    transport: str = "http"
    deadline: int = 30
    protocols: tuple[str, ...] = ()

    def match(self, path):
        pattern = re.sub(r"\\\{([a-z_]+)\\\}", r"(?P<\1>[^/]+)", re.escape(self.path))
        return re.fullmatch(pattern, path)


ROUTES = (
    Route("/_gateway/healthz"), Route("/_gateway/session", ("POST",), schema="session"),
    Route("/"), Route("/dashboard"), Route("/dashboard/"), Route("/dashboard/v2"), Route("/dashboard/v2/"),
    Route("/dashboard/styles.css"), Route("/dashboard/v2/styles.css"), Route("/_gateway/dashboard.js"),
    Route("/v2", permission="read"), Route("/docs", permission="read"), Route("/redoc", permission="read"),
    Route("/openapi.json", permission="read"),
    Route("/health"), Route("/protected-health"), Route("/metrics"), Route("/metrics/base"),
    Route("/detect", ("POST",), deadline=120), Route("/incidents"), Route("/incidents/metrics/base"),
    Route("/incidents/detect", ("POST",), deadline=120), Route("/incidents/{event_hash}"),
    Route("/api/dashboard/stats", permission="read", schema="empty", deadline=60),
    Route("/api/dashboard/trigger", ("POST",), "operate", "trigger", deadline=120),
    Route("/api/v2/prevention/attacks", permission="read", schema="pagination"),
    Route("/api/v2/prevention/registry", permission="read", schema="empty", deadline=60),
    Route("/api/v2/prevention/sync", ("POST",), "operate", "empty", deadline=120),
    Route("/api/v2/threats/distribution", permission="read", schema="empty"),
    Route("/api/v2/simulator/scenarios", permission="read", schema="empty"),
    Route("/api/v2/simulator/scenarios/{scenario_id}", permission="read", schema="scenario"),
    Route("/api/v2/simulator/blockchain/status", permission="read", schema="empty", deadline=60),
    Route("/api/v2/simulator/execute", ("POST",), "operate", "execute", deadline=120),
    Route("/api/v2/simulator/recovery/track/{event_hash}", ("POST",), "operate", "hash"),
    Route("/v2/verify", ("POST",), "read", "verify"),
)


class Execute(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    scenario_id: str = Field(min_length=1, max_length=64)
    custom_intensity: int | None = Field(default=None, ge=1, le=1_000_000)
    commit_onchain: bool = True


class Trigger(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    attack_type: str = Field(default="DoS", min_length=1, max_length=100, pattern=r"^[A-Za-z0-9 _-]+$")
    packet_count: int = Field(default=400, ge=1, le=1_000_000)
    src_ip: str = Field(default="198.51.100.42", max_length=45)
    dst_ip: str = Field(default="10.0.0.5", max_length=45)
    dst_port: int = Field(default=80, ge=1, le=65535)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_address(cls, value):
        if "%" in value:
            raise ValueError("Address must omit its interface scope")
        ip_address(value)
        return value


def validate(route, params, raw_query, body):
    if route.schema is None:
        return
    query = parse_qsl(raw_query.decode("ascii"), keep_blank_values=True, strict_parsing=True,
                      max_num_fields=16, errors="strict")
    if route.schema == "pagination":
        if any(count > 1 for count in Counter(key for key, _ in query).values()):
            raise ValueError("Duplicate query field")
        for key, value in query:
            cap = {"limit": 200, "offset": 100_000}.get(key)
            if cap is None or not re.fullmatch(r"[0-9]{1,6}", value) or not (key == "limit") <= int(value) <= cap:
                raise ValueError("Invalid pagination")
    elif query:
        raise ValueError("Unexpected query fields")
    if route.schema in {"verify", "execute", "trigger"}:
        value = parse_json(body)
        if route.schema == "verify":
            from cf_v2.verification_request import validate_request
            validate_request(value)
        else:
            try:
                model = (Execute if route.schema == "execute" else Trigger).model_validate(value)
            except ValidationError:
                raise ValueError("Invalid request fields") from None
            if route.schema == "execute":
                check_scenario(model.scenario_id)
    elif body:
        raise ValueError("Unexpected request body")
    if route.schema == "scenario":
        check_scenario(params["scenario_id"])
    if route.schema == "hash" and not re.fullmatch(r"[0-9a-fA-F]{64}", params["event_hash"]):
        raise ValueError("Invalid event hash")


def check_scenario(value):
    from chainforensics.simulator.cicids_scenarios import get_scenario_by_id

    if not re.fullmatch(r"[a-z0-9-]{1,64}", value) or get_scenario_by_id(value) is None:
        raise ValueError("Unknown scenario")


INJECTION = re.compile(r"(?i)\b(?:union\s+(?:all\s+)?select|drop\s+table)\b|<\s*script\b")
TRAVERSAL = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")


def discretionary(query, body, content_type):
    try:
        fields = list(value for _, value in parse_qsl(query.decode("ascii"), max_num_fields=128))
        if body and content_type == "application/json":
            value = parse_json(body)
            if isinstance(value, dict):
                fields.extend(item for item in value.values() if isinstance(item, str))
    except ValueError:
        return None
    for value in fields[:128]:
        fragment = value[:4096]
        if INJECTION.search(fragment):
            return "gw_injection_indicator"
        if TRAVERSAL.search(fragment):
            return "gw_traversal_indicator"
        if len(value) > 4096:
            return "gw_field_length"
    return None
