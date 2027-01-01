"""Validated protected launcher with an independently bound loopback child."""

import os
import subprocess
import sys
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import urlsplit

import uvicorn

from cf_v2.gateway.app import Gateway, Settings
from cf_v2.gateway.auth import Credentials
from cf_v2.gateway.evidence import configured_evidence
from cf_v2.flags import LoggingMode, MonitorMode, Switch, load_flags


def backend(flags):
    if flags.verify == Switch.ON:
        from cf_v2.verify_api import configured_app

        return configured_app(flags)
    return "chainforensics.api.main:app"


def run(flags):
    env = os.environ
    upstream_port = int(env.get("CF_GATEWAY_UPSTREAM_PORT", "8001"))
    listen_port = int(env.get("CF_GATEWAY_PORT", "8443"))
    if not (1 <= upstream_port <= 65535 and 1 <= listen_port <= 65535 and upstream_port != listen_port):
        raise ValueError("Gateway and upstream ports must be valid and distinct")
    public_origin = env.get("CF_GATEWAY_PUBLIC_ORIGIN", "")
    tls_key, tls_cert = (env.get(f"CF_GATEWAY_TLS_{kind}", "") for kind in ("KEY", "CERT"))
    if not tls_key or not tls_cert or not all(Path(asset).is_file() for asset in (tls_key, tls_cert)):
        raise ValueError("Gateway requires TLS certificate and key files")
    origins = frozenset(filter(None, env.get("CF_GATEWAY_ALLOWED_ORIGINS", "").split(",")))
    settings = Settings(flags.gateway.value, f"http://127.0.0.1:{upstream_port}", public_origin, origins,
                        Credentials.from_environment())
    port = urlsplit(public_origin).port or 443
    if port != listen_port:
        raise ValueError("Gateway public origin must match the TLS listener port")
    evidence = configured_evidence(flags, env)
    live, stream_key, streams = None, None, ()
    if Switch.ON in (flags.alerts, flags.live_monitor, flags.rpc_monitor, flags.wallet_watch, flags.correlation,
                     flags.health):
        from cf_v2.live_service import ALERT_ROUTE, LiveService

        live = LiveService(flags, env, evidence)
        if flags.alerts == Switch.ON:
            stream_key = token_urlsafe(32)
            streams = (ALERT_ROUTE,)
    coverage = None
    if flags.health == Switch.ON:
        from cf_v2.health.coverage import Coverage

        coverage = Coverage(live.health, live.sentinel.uri_path)
    threat = None
    if flags.threat_score == Switch.ON:
        from cf_v2.hash_provider import HashProvider
        from cf_v2.threat_projection import ThreatProjection

        threat_path = Path(env["CF_V8_THREAT_DB"])
        if flags.logging_mode != LoggingMode.SYNCHRONOUS or not threat_path.is_absolute():
            raise ValueError("Threat scoring requires synchronous V2 evidence and a dedicated absolute state path")
        trusted_rpc = Switch(env.get("CF_V8_TRUST_RPC_JOURNAL", "off")) == Switch.ON
        if trusted_rpc and env.get("CF_V5_RPC_JSONL"):
            raise ValueError("Fixture RPC telemetry cannot supply trusted recurrence")
        threat = ThreatProjection(threat_path, env["CF_GATEWAY_EVIDENCE_DB"], HashProvider.from_flags(flags),
                                  correlation=live.correlation if live else None, trusted_rpc=trusted_rpc)
    recovery = None
    if flags.multicheck_verify == Switch.ON:
        from cf_v2.recovery_api import RecoveryView

        recovery = RecoveryView(env["CF_V8_RECOVERY_DB"], env["CF_V8_RECOVERY_SCOPE"])
    policy_api = None
    if flags.tx_firewall == MonitorMode.MONITOR and env.get("CF_V9_POLICY_CONFIG"):
        from cf_v2.tx_firewall.api import configured_api

        policy_api = configured_api(flags, env, settings, threat, live.telegram if live else None)
    gateway = Gateway(settings, evidence, streams=streams, enable_verify=flags.verify == Switch.ON,
                      live=live, stream_key=stream_key, coverage=coverage, threat=threat, recovery=recovery,
                      policy_api=policy_api)
    child_env = {key: value for key, value in env.items() if not key.startswith(
        ("CF_GATEWAY_", "CF_V5_", "CF_V6_", "CF_V7_", "CF_V8_", "CF_V9_", "V2_TELEGRAM_"))}
    if stream_key:
        child_env["CF_V5_INTERNAL_KEY"] = stream_key
        child_env["CF_V5_ALERT_DB"] = env["CF_V5_ALERT_DB"]
    child = subprocess.Popen([sys.executable, "-m", "cf_v2.gateway.launch", str(upstream_port)], env=child_env)
    try:
        uvicorn.run(gateway.app, host="0.0.0.0", port=listen_port, proxy_headers=False, access_log=False,
                    server_header=False, ssl_keyfile=tls_key, ssl_certfile=tls_cert,
                    ws_max_size=65536, ws_max_queue=4, timeout_keep_alive=5)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def run_upstream(flags, port):
    app = backend(flags)
    if flags.alerts == Switch.ON:
        from chainforensics.api.main import app as frozen_app
        from cf_v2.live_service import alert_path, stream_route

        app = frozen_app if isinstance(app, str) else app
        app.router.routes.insert(0, stream_route(alert_path(os.environ), os.environ.get("CF_V5_INTERNAL_KEY")))
    uvicorn.run(app, host="127.0.0.1", port=port, proxy_headers=False,
                access_log=False, ws_max_size=65536, ws_max_queue=4)


if __name__ == "__main__":
    run_upstream(load_flags(), int(sys.argv[1]))
