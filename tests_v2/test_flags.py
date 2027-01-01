import importlib
from dataclasses import asdict

import pytest

from cf_v2.flags import EgressMode, Flags, HashAlgorithm, LoggingMode, MonitorMode, OSFirewallMode, Switch, load_flags

SWITCHES = (
    "dual_hash", "hash_chain", "merkle", "verify", "live_monitor", "rpc_monitor",
    "alerts", "wallet_watch", "correlation", "health", "threat_score", "multicheck_verify",
    "guardian", "host_integrity", "assistant",
)
TYPES = {
    **dict.fromkeys(SWITCHES, Switch),
    "hash_algo": HashAlgorithm,
    "logging_mode": LoggingMode,
    "gateway": MonitorMode,
    "tx_firewall": MonitorMode,
    "os_firewall": OSFirewallMode,
    "egress": EgressMode,
}
ALLOWED = {
    Switch: ("off", "on"),
    HashAlgorithm: ("sha512", "sha256", "sha3_256", "keccak256", "sha512_256"),
    LoggingMode: ("off", "on", "synchronous", "time_batched", "size_batched", "merkle_batched"),
    MonitorMode: ("off", "monitor", "enforce"),
    OSFirewallMode: ("off", "dry_run", "enforce"),
    EgressMode: ("off", "monitor", "dry_run", "enforce"),
}


def test_all_defaults():
    expected = {**dict.fromkeys(TYPES, "off"), "hash_algo": "sha512"}
    assert asdict(load_flags({})) == expected
    assert all(type(getattr(Flags(), name)) is flag_type for name, flag_type in TYPES.items())


@pytest.mark.parametrize("name,flag_type", TYPES.items())
def test_supported_flag_values(name, flag_type):
    key = f"V2_{name.upper()}"
    assert tuple(member.value for member in flag_type) == ALLOWED[flag_type]
    for value in ALLOWED[flag_type]:
        assert getattr(load_flags({key: value}), name) is flag_type(value)


@pytest.mark.parametrize("name", TYPES)
def test_invalid_values_fail_loudly(name):
    key = f"V2_{name.upper()}"
    other_modes = {"off", "on", "monitor", "dry_run", "enforce", "sha256"} - set(ALLOWED[TYPES[name]])
    for invalid in ("", "invalid", "off ", "ON", *sorted(other_modes)):
        with pytest.raises(ValueError, match=f"Invalid {key}"):
            load_flags({key: invalid})


@pytest.mark.parametrize("key", ("V2_UNKNOWN", "V2_HASH_ALG", "v2_merkle"))
def test_unknown_flags_fail_loudly(key):
    with pytest.raises(ValueError, match=f"Unknown v2 flag.*{key}"):
        load_flags({key: "off"})


def test_unrelated_environment_is_ignored():
    assert load_flags({"UNRELATED": "invalid"}) == Flags()


def test_launcher_checks_flags_before_starting(monkeypatch):
    launcher = importlib.import_module("cf_v2.__main__")
    monkeypatch.setenv("V2_GATEWAY", "invalid")
    with pytest.raises(SystemExit, match="Invalid V2_GATEWAY"):
        launcher.main()


def test_launcher_enables_the_additive_verifier(monkeypatch):
    import uvicorn
    from fastapi import FastAPI

    from cf_v2 import verify_api

    launcher = importlib.import_module("cf_v2.__main__")
    app = FastAPI()
    started = []
    monkeypatch.setenv("V2_VERIFY", "on")

    def configure(flags):
        assert flags.verify == Switch.ON
        return app

    monkeypatch.setattr(verify_api, "configured_app", configure)
    monkeypatch.setattr(uvicorn, "run", lambda application, **kwargs: started.append((application, kwargs)))
    launcher.main()
    assert started == [(app, {"host": "127.0.0.1", "port": 8000})]


def test_launcher_serves_v1_with_default_flags(monkeypatch):
    import os
    import uvicorn

    launcher = importlib.import_module("cf_v2.__main__")
    for key in tuple(os.environ):
        if key.upper().startswith("V2_"):
            monkeypatch.delenv(key)
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **options: calls.append((app, options)))
    launcher.main()
    assert calls == [("chainforensics.api.main:app", {"host": "127.0.0.1", "port": 8000})]
