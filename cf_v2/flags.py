"""Strict, typed configuration for the v2 feature flags."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, fields
from enum import StrEnum


class Switch(StrEnum):
    OFF = "off"
    ON = "on"


class HashAlgorithm(StrEnum):
    SHA512 = "sha512"
    SHA256 = "sha256"
    SHA3_256 = "sha3_256"
    KECCAK256 = "keccak256"
    SHA512_256 = "sha512_256"


class LoggingMode(StrEnum):
    OFF = "off"
    ON = "on"
    SYNCHRONOUS = "synchronous"
    TIME_BATCHED = "time_batched"
    SIZE_BATCHED = "size_batched"
    MERKLE_BATCHED = "merkle_batched"


class MonitorMode(StrEnum):
    OFF = "off"
    MONITOR = "monitor"
    ENFORCE = "enforce"


class OSFirewallMode(StrEnum):
    OFF = "off"
    DRY_RUN = "dry_run"
    ENFORCE = "enforce"


class EgressMode(StrEnum):
    OFF = "off"
    MONITOR = "monitor"
    DRY_RUN = "dry_run"
    ENFORCE = "enforce"


@dataclass(frozen=True, slots=True)
class Flags:
    hash_algo: HashAlgorithm = HashAlgorithm.SHA512
    dual_hash: Switch = Switch.OFF
    hash_chain: Switch = Switch.OFF
    merkle: Switch = Switch.OFF
    verify: Switch = Switch.OFF
    logging_mode: LoggingMode = LoggingMode.OFF
    gateway: MonitorMode = MonitorMode.OFF
    live_monitor: Switch = Switch.OFF
    rpc_monitor: Switch = Switch.OFF
    alerts: Switch = Switch.OFF
    wallet_watch: Switch = Switch.OFF
    correlation: Switch = Switch.OFF
    health: Switch = Switch.OFF
    threat_score: Switch = Switch.OFF
    multicheck_verify: Switch = Switch.OFF
    tx_firewall: MonitorMode = MonitorMode.OFF
    guardian: Switch = Switch.OFF
    os_firewall: OSFirewallMode = OSFirewallMode.OFF
    host_integrity: Switch = Switch.OFF
    egress: EgressMode = EgressMode.OFF
    assistant: Switch = Switch.OFF


def load_flags(environment: Mapping[str, str] | None = None) -> Flags:
    env = os.environ if environment is None else environment
    by_key = {f"V2_{field.name.upper()}": field for field in fields(Flags)}
    channel_settings = {"V2_TELEGRAM_BOT_TOKEN", "V2_TELEGRAM_ALLOWED_CHAT_IDS"}
    unknown = sorted(key for key in env if key.upper().startswith("V2_")
                     and key not in by_key and key not in channel_settings)
    if unknown:
        raise ValueError(f"Unknown v2 flag(s): {', '.join(unknown)}")

    values = {}
    for key, field in by_key.items():
        if key in env:
            enum_type = type(field.default)
            try:
                values[field.name] = enum_type(env[key])
            except ValueError as exc:
                allowed = " | ".join(member.value for member in enum_type)
                raise ValueError(f"Invalid {key}; expected {allowed}") from exc
    return Flags(**values)
