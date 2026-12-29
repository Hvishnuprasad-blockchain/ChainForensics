"""Validated protected launcher with an independently bound loopback child."""

import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn

from cf_v2.gateway.app import Gateway, Settings
from cf_v2.gateway.auth import Credentials
from cf_v2.gateway.evidence import configured_evidence
from cf_v2.flags import Switch, load_flags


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
    gateway = Gateway(settings, evidence, enable_verify=flags.verify == Switch.ON)
    child_env = {key: value for key, value in env.items() if not key.startswith("CF_GATEWAY_")}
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
    uvicorn.run(backend(flags), host="127.0.0.1", port=port, proxy_headers=False,
                access_log=False, ws_max_size=65536, ws_max_queue=4)


if __name__ == "__main__":
    run_upstream(load_flags(), int(sys.argv[1]))
