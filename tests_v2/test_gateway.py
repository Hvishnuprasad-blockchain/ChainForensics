"""Gateway qualification using isolated ASGI and loopback fixtures."""

import asyncio
import json
import socket
import threading
from contextlib import contextmanager
from time import monotonic, sleep, time

import httpx
import pytest
import uvicorn
from starlette.applications import Starlette
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route as HTTPRoute, WebSocketRoute
from starlette.testclient import TestClient
from websockets.sync.client import connect

from cf_v2.gateway.app import Budgets, Denied, Gateway, Settings
from cf_v2.gateway.auth import CredentialError, Credentials, SigningKey
from cf_v2.gateway.evidence import Evidence
from cf_v2.gateway.policy import ROUTES, Route

ORIGIN = "https://gateway.test"
OTHER = "https://client.test"


class RecordingLogger:
    def __init__(self):
        self.events = []
        self.failed = False

    def accept(self, event_id, event):
        if self.failed:
            raise OSError("fixture")
        self.events.append(event)

    def run_ready(self):
        pass


@contextmanager
def listening(app):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error", proxy_headers=False))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        deadline = monotonic() + 5
        while not server.started and thread.is_alive() and monotonic() < deadline:
            sleep(0.01)
        assert server.started
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            thread.join(5)
            assert not thread.is_alive()


@pytest.fixture
def creds():
    now = int(time())
    return Credentials("test-issuer", "test-audience", SigningKey("active", bytes(range(64)), now - 20, now + 600),
                       SigningKey("previous", bytes(reversed(range(64))), now - 600, now + 30))


@pytest.fixture
def upstream():
    closed = threading.Event()

    async def documents(request):
        return JSONResponse({"path": request.url.path, "authorization": request.headers.get("authorization")})

    async def feed(_request):
        async def events():
            try:
                yield b"data: first\n\n"
                await asyncio.sleep(0.15)
                yield b"data: second\n\n"
                await asyncio.sleep(60)
            finally:
                closed.set()
        return StreamingResponse(events(), media_type="text/event-stream")

    async def echo(ws):
        await ws.accept()
        message = await ws.receive_text()
        await ws.send_text(message)
        await ws.receive()

    app = Starlette(routes=[HTTPRoute("/feed", feed), WebSocketRoute("/ws", echo),
                            HTTPRoute("/{path:path}", documents, methods=["GET", "POST"])])
    with listening(app) as url:
        yield url, closed


def gateway(creds, upstream, mode="monitor", logger=None):
    logger = RecordingLogger() if logger is None else logger
    settings = Settings(mode, upstream, ORIGIN, frozenset({OTHER}), creds)
    proxy = Gateway(settings, Evidence(logger), streams=(Route("/feed", permission="read", transport="sse"),
                                                         Route("/ws", permission="read", transport="ws")))
    return proxy, logger


def bearer(creds, scopes=("read", "operate"), ttl=300):
    return {"Authorization": f"Bearer {creds.issue('client', scopes, ttl)}"}


def test_rotation_and_token_validation(creds):
    assert creds.verify(creds.issue("client", ["read"])).scopes == {"read"}
    now = int(time())
    token = Credentials(creds.issuer, creds.audience, creds.previous).issue("client", ["read"], now=now - 30)
    assert creds.verify(token, now).deadline == creds.previous.ends
    expired = creds.issue("client", ["read"], ttl=1, now=now - 2)
    parts = creds.issue("client", ["read"]).split(".")
    parts[2] = ("B" if parts[2][0] == "A" else "A") + parts[2][1:]
    for value, instant in ((token, creds.previous.ends), (expired, now), (".".join(parts), now), ("bad", now)):
        with pytest.raises(CredentialError):
            creds.verify(value, instant)


def test_signing_environment_and_trusted_issuer(creds, monkeypatch, capsys):
    import sys

    from cf_v2.gateway import auth

    env = {"CF_GATEWAY_ISSUER": creds.issuer, "CF_GATEWAY_AUDIENCE": creds.audience}
    for label, key in (("ACTIVE", creds.active), ("PREVIOUS", creds.previous)):
        fields = {"KID": key.kid, "SECRET": auth.encode(key.secret), "START": str(key.starts), "END": str(key.ends)}
        env.update({f"CF_GATEWAY_{label}_{name}": value for name, value in fields.items()})
    assert Credentials.from_environment(env) == creds
    with pytest.raises(ValueError, match="Incomplete"):
        Credentials.from_environment(env | {"CF_GATEWAY_PREVIOUS_START": "invalid"})
    with pytest.raises(ValueError, match="Invalid gateway signing key"):
        Credentials.from_environment(env | {"CF_GATEWAY_ACTIVE_SECRET": auth.encode(b"short")})
    with pytest.raises(ValueError, match="rotation overlap"):
        Credentials.from_environment(env | {"CF_GATEWAY_PREVIOUS_KID": creds.active.kid})
    with pytest.raises(ValueError, match="validity window"):
        Credentials.from_environment({key: value for key, value in env.items() if "PREVIOUS" not in key}
                                     | {"CF_GATEWAY_ACTIVE_END": str(int(time()) - 1)})
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(sys, "argv", ["issue", "fixture-owner", "read", "--ttl", "60"])
    auth.main()
    output = capsys.readouterr()
    assert creds.verify(output.out.strip()).subject == "fixture-owner"
    assert not output.err


@pytest.mark.parametrize("mode", ["monitor", "enforce"])
def test_routes_mandatory_policy_and_evidence(creds, upstream, mode):
    proxy, logger = gateway(creds, upstream[0], mode)
    with TestClient(proxy.app, base_url=ORIGIN) as client:
        for route in ROUTES:
            if route.permission:
                path = route.path.replace("{scenario_id}", "cicids-benign").replace("{event_hash}", "a" * 64)
                assert client.request(route.methods[0], path).status_code == 401
        assert client.get("/health", headers={"Origin": "https://blocked.test"}).status_code == 403
        assert client.get("/health", headers={"Content-Length": "1048577"}).status_code == 413
        auth = bearer(creds)
        assert client.get("/api/v2/threats/distribution", headers=auth).json()["authorization"] is None
        assert client.get("/api/v2/prevention/attacks?limit=0", headers=auth).status_code == 422
        assert client.post("/api/v2/simulator/execute", headers=auth, json={"scenario_id": "missing"}).status_code == 422
        assert client.get("/health?filter=../fixture").status_code == (200 if mode == "monitor" else 403)
        assert client.get("/health?filter=union+select").status_code == (200 if mode == "monitor" else 403)
        preflight = client.options("/api/v2/threats/distribution", headers={"Origin": OTHER,
                                   "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"})
        assert preflight.status_code == 204
        assert preflight.headers["access-control-allow-origin"] == OTHER
        assert client.get("/health", headers={"X-Forwarded-For": "203.0.113.2"}).status_code == 200
    assert {"gw_auth_missing", "gw_traversal_indicator", "gw_injection_indicator"} <= {item["type"] for item in logger.events}
    assert creds.active.kid not in json.dumps(logger.events)
    assert all(item["layer"] == "gateway" for item in logger.events)


def test_cookie_and_csrf(creds, upstream):
    proxy, _ = gateway(creds, upstream[0])
    with TestClient(proxy.app, base_url=ORIGIN) as client:
        auth = bearer(creds, ttl=30)
        assert client.post("/_gateway/session", headers=auth | {"Origin": OTHER}).status_code == 403
        assert client.post("/_gateway/session", headers={"Origin": ORIGIN}).status_code == 401
        reply = client.post("/_gateway/session", headers=auth | {"Origin": ORIGIN})
        assert reply.status_code == 204
        cookie = reply.headers["set-cookie"]
        assert all(item in cookie for item in ("__Host-", "HttpOnly", "Secure", "SameSite=strict", "expires="))
        assert 0 < int(cookie.split("Max-Age=")[1].split(";")[0]) <= 30
        assert client.get("/api/dashboard/stats", headers={"Sec-Fetch-Site": "same-origin"}).status_code == 200
        assert client.post("/api/dashboard/trigger", json={}).status_code == 403
        form = {"attack_type": "DoS", "packet_count": 400, "src_ip": "198.51.100.42", "dst_ip": "2001:db8::1",
                "dst_port": 443}
        assert client.post("/api/dashboard/trigger", headers={"Origin": ORIGIN}, json=form).status_code == 200
        assert client.post("/api/dashboard/trigger", headers={"Origin": ORIGIN},
                           json=form | {"dst_port": "443"}).status_code == 422
        assert client.post("/api/dashboard/trigger", headers={"Origin": ORIGIN},
                           json=form | {"src_ip": "invalid"}).status_code == 422


def test_streams_real_loopback(creds, upstream):
    proxy, logger = gateway(creds, upstream[0])
    with listening(proxy.app) as url:
        headers = {"Host": "gateway.test", "Origin": ORIGIN}
        assert httpx.get(url + "/feed", headers=headers).status_code == 401
        assert httpx.get(url + "/feed", headers=headers | {"Authorization": "Bearer broken"}).status_code == 401
        assert httpx.get(url + "/feed", headers=headers | {"Origin": "https://blocked.test"}).status_code == 403
        with httpx.stream("GET", url + "/feed", headers=headers | bearer(creds)) as response:
            assert response.status_code == 200
            lines = response.iter_lines()
            assert next(lines) == "data: first"
            assert next(lines) == ""
            assert next(lines) == "data: second"
        assert upstream[1].wait(2)
        upstream[1].clear()
        with httpx.stream("GET", url + "/feed", headers=headers | bearer(creds, ttl=2), timeout=5) as response:
            assert response.status_code == 200
            assert list(response.iter_lines()) == ["data: first", "", "data: second", ""]
        assert upstream[1].wait(2)
        from websockets.exceptions import InvalidStatus

        port = int(url.rsplit(":", 1)[1])
        for reject, origin in (({}, ORIGIN), ({"Authorization": "Bearer invalid"}, ORIGIN), (bearer(creds), "https://blocked.test")):
            with socket.create_connection(("127.0.0.1", port)) as sock, pytest.raises(InvalidStatus):
                connect("ws://gateway.test/ws", sock=sock, origin=origin, additional_headers=reject, proxy=None)
        # The URI authority sets the browser Host while the supplied socket fixes the network destination.
        with socket.create_connection(("127.0.0.1", port)) as sock:
            try:
                client = connect("ws://gateway.test/ws", sock=sock, origin=ORIGIN,
                                 additional_headers=bearer(creds, ttl=3), proxy=None)
            except InvalidStatus as exc:
                sleep(.1)
                raise AssertionError([item["type"] for item in logger.events]) from exc
            with client:
                client.send("fixture")
                assert client.recv() == "fixture"
                from websockets.exceptions import ConnectionClosed
                with pytest.raises(ConnectionClosed) as expired:
                    client.recv(timeout=4)
                assert expired.value.rcvd.code == 1008
    assert {item["details"]["transport"] for item in logger.events if item["type"] == "gw_auth_expired"} == {"ws", "sse"}


def test_dashboard_shell_is_local_and_authenticated_actions_are_scoped(creds, upstream):
    proxy, _ = gateway(creds, upstream[0])
    with TestClient(proxy.app, base_url=ORIGIN) as client:
        page = client.get("/dashboard/")
        assert page.status_code == 200
        assert "script-src 'self'" in page.headers["content-security-policy"]
        assert 'src="/_gateway/dashboard.js"' in page.text
        assert client.get("/_gateway/dashboard.js").status_code == 200
        assert client.get("/dashboard/styles.css").status_code == 200
        assert client.post("/api/dashboard/trigger", headers=bearer(creds, ("read",)), json={}).status_code == 403


def test_rate_budget_and_failure(creds, upstream):
    now = [0]
    limit = Budgets(capacity=2, clock=lambda: now[0])
    limit.charge(("peer", "a"), 1)
    limit.charge(("peer", "b"), 1)
    with pytest.raises(Denied, match="gw_client_limit"):
        limit.charge(("peer", "a"), 1)
    with pytest.raises(Denied, match="gw_capacity_limit"):
        limit.charge(("route", "a"), 1)
    now[0] = 60
    limit.charge(("route", "a"), 1)
    with pytest.raises(Denied, match="gw_route_limit"):
        limit.charge(("route", "a"), 1)
    proxy, logger = gateway(creds, upstream[0])
    logger.failed = True
    with TestClient(proxy.app, base_url=ORIGIN) as client:
        assert client.get("/api/dashboard/stats").status_code == 401
        for _ in range(30):
            if not proxy.evidence.healthy:
                break
            sleep(.01)
        assert client.get("/health").status_code == 503
        assert client.get("/_gateway/healthz").status_code == 200
        assert proxy.evidence.lost == 1


def test_heuristic_benign_corpus():
    from urllib.parse import urlencode

    from cf_v2.gateway.policy import discretionary

    bodies = [
        {"scenario_id": "cicids-dos-hulk", "custom_intensity": 450, "commit_onchain": False},
        {"attack_type": "Port Scan", "packet_count": 400},
        {"attack_type": "DoS", "packet_count": 1},
        {"incident": {"label": "Union Street sensor"}, "proof": {"kind": "digest"}},
        {"flow_id": "normal-monitor-01", "attack_type": "SQLInjection"},
        {"note": "Select a table from the report"},
        {"label": "O'Connor"},
        {"filename": "report.2026.12.json"},
    ]
    queries = [{"limit": 50, "offset": 0}, {"attack_type": "Port Scan"}, {"label": "R&D"},
               {"reference": "IP v6 ::1"}, {"search": "gateway/rules"}, {"filter": "node_08"},
               {"incident": "a" * 64}, {"example": "a .. b"}]
    results = [discretionary(b"", json.dumps(body).encode(), "application/json") for body in bodies]
    results += [discretionary(urlencode(query).encode(), b"", "") for query in queries]
    false_positives = sum(result is not None for result in results)
    print(f"Benign heuristic matches: {false_positives}/{len(results)}")
    assert false_positives == 0


def test_chunked_limit_and_upstream_outage(creds, upstream):
    proxy, _ = gateway(creds, upstream[0])
    with TestClient(proxy.app, base_url=ORIGIN) as client:
        def chunks():
            for _ in range(5):
                yield b"x" * (256 * 1024)

        assert client.post("/detect", content=chunks()).status_code == 413

    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]
        proxy, _ = gateway(creds, f"http://127.0.0.1:{port}")
        with TestClient(proxy.app, base_url=ORIGIN) as client:
            assert client.get("/api/dashboard/stats").status_code == 401
            assert client.get("/api/dashboard/stats", headers=bearer(creds)).status_code == 502
            assert client.get("/_gateway/healthz").status_code == 200


def test_protected_launcher_uses_a_distinct_loopback_child(monkeypatch, tmp_path, creds):
    from cf_v2.flags import Flags, MonitorMode
    from cf_v2.gateway import launch

    tls = tmp_path / "fixture.pem"
    tls.touch()
    for key, value in {"PUBLIC_ORIGIN": "https://gateway.test:8443", "TLS_CERT": str(tls), "TLS_KEY": str(tls)}.items():
        monkeypatch.setenv(f"CF_GATEWAY_{key}", value)
    calls = []

    class Child:
        def poll(self):
            return None

        def terminate(self):
            calls.append("terminated")

        def wait(self, *, timeout):
            return 0

    monkeypatch.setattr(launch.Credentials, "from_environment", lambda: creds)
    monkeypatch.setattr(launch, "configured_evidence", lambda *_: Evidence(RecordingLogger()))
    monkeypatch.setattr(launch.subprocess, "Popen", lambda cmd, **opts: calls.append(cmd) or Child())
    monkeypatch.setattr(launch.uvicorn, "run", lambda app, **opts: calls.append(opts))
    launch.run(Flags(gateway=MonitorMode.MONITOR))
    assert calls[0][1:] == ["-m", "cf_v2.gateway.launch", "8001"]
    assert calls[1]["host"] == "0.0.0.0" and calls[1]["port"] == 8443
    assert calls[1]["proxy_headers"] is False and calls[1]["access_log"] is False
    assert calls[2] == "terminated"

    captured = []
    monkeypatch.setattr(launch.uvicorn, "run", lambda app, **opts: captured.append(opts))
    launch.run_upstream(Flags(), 8001)
    assert captured[0]["host"] == "127.0.0.1" and captured[0]["port"] == 8001


def test_v5_alert_snapshot_through_protected_gateway(tmp_path, creds):
    from datetime import datetime, timezone

    from cf_v2.alerts import AlertConfig, AlertStore
    from cf_v2.live_service import ALERT_ROUTE, INTERNAL_HEADER, stream_route
    from cf_v2.security_event import EventEntity, RedactedDetails, SecurityEvent

    store = AlertStore(tmp_path / "v5-alerts.sqlite3", AlertConfig())
    timestamp = datetime.now(timezone.utc)
    store.aggregate(SecurityEvent(
        id="stream-test", ts=timestamp, layer="rpc", entity=EventEntity(kind="client_id", value="fixture"),
        type="rpc_port_probe", severity="low", confidence=0.6, stage="recon",
        details=RedactedDetails(), incident_ref=None,
    ))
    key = "fixture-boot-capability"
    child = Starlette(routes=[stream_route(store.path, key)])
    with listening(child) as upstream:
        proxy = Gateway(Settings("monitor", upstream, ORIGIN, frozenset(), creds),
                        Evidence(RecordingLogger()), streams=(ALERT_ROUTE,), stream_key=key)
        path = ALERT_ROUTE.path
        assert httpx.get(upstream + path, headers={INTERNAL_HEADER: "guess"}).status_code == 403
        with listening(proxy.app) as endpoint, httpx.Client(base_url=endpoint, timeout=4) as client:
            headers = {"Host": "gateway.test"}
            assert client.get(path, headers=headers).status_code == 401
            assert client.get(path, headers={**headers, "Authorization": "Bearer invalid"}).status_code == 401
            authenticated = {**headers, **bearer(creds)}
            assert client.get(path, headers={**authenticated, "Origin": "https://unauthorized.test"}).status_code == 403
            for _ in range(2):
                with client.stream("GET", path, headers=authenticated) as response:
                    assert response.status_code == 200
                    line = next(response.iter_lines())
                    assert line.startswith("data: ") and "rpc_port_probe" in line
