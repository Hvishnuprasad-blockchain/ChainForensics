"""Separate application-layer HTTP, SSE and WebSocket reverse proxy."""

import asyncio
import re
import sqlite3
from collections import Counter
from contextlib import asynccontextmanager, nullcontext, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from time import monotonic, time
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route as HttpRoute, WebSocketRoute
from starlette.websockets import WebSocketDisconnect
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, WebSocketException

from cf_v2.canonical import MAX_BYTES
from cf_v2.gateway.auth import COOKIE, CredentialError, Credentials
from cf_v2.gateway.policy import ROUTES, discretionary, validate

HOP = {b"connection", b"keep-alive", b"proxy-authenticate", b"proxy-authorization", b"te", b"trailer",
       b"transfer-encoding", b"upgrade", b"proxy-connection"}
STRIP = HOP | {b"host", b"origin", b"cookie", b"authorization", b"content-length", b"forwarded",
               b"x-real-ip", b"x-correlation-id", b"x-cf-v5-stream"}
ALLOW_HEADERS = {"authorization", "content-type", "x-api-key", "last-event-id"}
SECURITY = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY", "Cache-Control": "no-store"}
SAFE_RAW = re.compile(rb"/[A-Za-z0-9._~/{}/-]*")


@dataclass(frozen=True)
class Settings:
    mode: str
    upstream: str
    public_origin: str
    origins: frozenset[str]
    credentials: Credentials

    def __post_init__(self):
        if self.mode not in {"monitor", "enforce"}:
            raise ValueError("Invalid enabled gateway mode")
        parsed = urlsplit(self.upstream)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port or parsed.netloc != f"127.0.0.1:{parsed.port}" or parsed.path or parsed.query or parsed.fragment:
            raise ValueError("Gateway upstream must be a fixed IPv4 loopback HTTP authority")
        for origin in self.origins | {self.public_origin}:
            parsed = urlsplit(origin)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                    or origin != f"https://{parsed.netloc}" or any(ch.isspace() for ch in origin)):
                raise ValueError("Gateway origins must be exact HTTPS origins")


class Denied(Exception):
    def __init__(self, status, reason):
        self.status = status
        self.reason = reason


class Budgets:
    def __init__(self, capacity=8192, clock=monotonic):
        self.counts = {}
        self.capacity = capacity
        self.clock = clock
        self.window = -1
        self.streams = Counter()

    def charge(self, key, limit):
        window = int(self.clock() // 60)
        if self.window != window:
            self.counts.clear()
            self.window = window
        if key not in self.counts and len(self.counts) >= self.capacity:
            raise Denied(429, "gw_capacity_limit")
        count = self.counts.get(key, 0)
        if count >= limit:
            raise Denied(429, "gw_route_limit" if key[0] == "route" else "gw_client_limit")
        self.counts[key] = count + 1

    @asynccontextmanager
    async def streaming(self, subject):
        if self.streams.total() >= 64 or self.streams[subject] >= 8:
            raise Denied(429, "gw_capacity_limit")
        self.streams[subject] += 1
        try:
            yield
        finally:
            self.streams[subject] -= 1
            if not self.streams[subject]:
                del self.streams[subject]


def relay_headers(raw, response=False, legacy=False):
    connection = {item.strip().lower() for key, value in raw if key == b"connection" for item in value.split(b",")}
    blocked = (HOP | {b"set-cookie", b"server"} if response else STRIP) | connection
    return [(key, value) for key, value in raw if key not in blocked and not key.startswith(b"x-forwarded-")
            and not key.startswith(b"access-control-") and (legacy or key != b"x-api-key")]


class Gateway:
    def __init__(self, settings, evidence, streams=(), enable_verify=True, live=None, stream_key=None, coverage=None,
                 threat=None, recovery=None, confirmation_worker=None, policy_api=None):
        self.settings = settings
        self.evidence = evidence
        self.live = live
        self.health = getattr(live, "health", None)
        self.health_progress = {}
        self.stream_key = stream_key
        self.coverage = coverage
        self.routes = tuple(route for route in ROUTES if enable_verify or route.path != "/v2/verify") + tuple(streams)
        if coverage is not None:
            from cf_v2.health.coverage import COVERAGE_ROUTE

            self.coverage_route = COVERAGE_ROUTE
            self.routes += (COVERAGE_ROUTE,)
        else:
            self.coverage_route = None
        self.threat = threat
        self.threat_route = None
        if threat is not None:
            from cf_v2.threat_projection import THREAT_ROUTE

            self.threat_route = THREAT_ROUTE
            self.routes += (THREAT_ROUTE,)
        self.recovery = recovery
        self.confirmation_worker = confirmation_worker
        self.recovery_route = None
        if recovery is not None:
            from cf_v2.recovery_api import RECOVERY_ROUTE

            self.recovery_route = RECOVERY_ROUTE
            self.routes += (RECOVERY_ROUTE,)
        self.policy_api = policy_api
        self.policy_routes = ()
        if policy_api is not None:
            from cf_v2.tx_firewall.api import ROUTES as POLICY_ROUTES

            self.policy_routes = POLICY_ROUTES
            self.routes += POLICY_ROUTES
        if any(route.transport not in {"ws", "sse"} or route.permission is None or not SAFE_RAW.fullmatch(route.path.encode())
               or "{" in route.path or "}" in route.path for route in streams):
            raise ValueError("Stream entries must declare authenticated fixed paths")
        if len({(route.path, route.transport == "ws") for route in self.routes}) != len(self.routes):
            raise ValueError("Conflicting gateway route entries")
        self.budgets = Budgets()
        self.http_slots = 0
        async def http_dispatch(scope, receive, send):
            response = await self.http(Request(scope, receive))
            await response(scope, receive, send)

        self.app = Starlette(routes=[HttpRoute("/{path:path}", HTTPDispatch(http_dispatch)),
                                     WebSocketRoute("/{path:path}", self.websocket)], lifespan=self.lifespan)

    @asynccontextmanager
    async def lifespan(self, _app):
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=httpx.Timeout(30, connect=3),
                                     limits=httpx.Limits(max_connections=128, max_keepalive_connections=32)) as client:
            self.client = client
            if self.health:
                workers = [asyncio.create_task(self.health.track(component, job, probe))
                           for component, job, probe in self.health_workers()]
            else:
                workers = [asyncio.create_task(self.evidence.persist()), asyncio.create_task(self.evidence.anchor())]
            if self.threat is not None:
                workers.append(asyncio.create_task(self.threat.run()))
            if self.confirmation_worker is not None:
                workers.append(asyncio.create_task(self.confirmation_worker.run()))
            try:
                async with self.live.lifespan() if self.live else nullcontext():
                    yield
            finally:
                with suppress(TimeoutError):
                    await asyncio.wait_for(self.evidence.pending.join(), 5)
                for worker in workers:
                    worker.cancel()
                await asyncio.gather(*workers, return_exceptions=True)

    def health_workers(self):
        from cf_v2.health.components import Sample

        yield "gateway", self.gateway_pulse, lambda: Sample(work="idle")
        yield "upstream", lambda: self.probe_loop("upstream"), lambda: self.probe_sample("upstream")
        yield "v1_detector", self.gateway_pulse, lambda: self.probe_sample("v1_detector")
        if self.live.store:
            yield "alert_stream", lambda: self.probe_loop("alert_stream"), lambda: self.probe_sample("alert_stream")
        yield "gateway_evidence", self.evidence.persist, lambda: Sample(
            work="busy" if self.evidence.active or self.evidence.pending.qsize() else "idle",
            checkpoint=str(self.evidence.accepted), depth=self.evidence.pending.qsize(),
            dropped=self.evidence.lost, status="healthy" if self.evidence.healthy else "degraded")
        yield "anchoring_writer", self.evidence.anchor, self.anchor_probe

    @staticmethod
    async def gateway_pulse():
        while True:
            await asyncio.sleep(1)

    async def probe_loop(self, component):
        count = 0
        while True:
            try:
                if component == "upstream":
                    result = await self.client.get(self.settings.upstream + "/health", timeout=1.)
                    result.raise_for_status()
                else:
                    headers = {"x-cf-v5-stream": self.stream_key or ""}
                    async with asyncio.timeout(1.):
                        async with self.client.stream("GET", self.settings.upstream + "/api/v2/alerts/stream",
                                                      headers=headers) as response:
                            response.raise_for_status()
                            line = await anext(response.aiter_lines(), "")
                            if not line.startswith("data: "):
                                raise ValueError("Missing alert stream snapshot")
                count += 1
                self.health_progress[component] = ("healthy", count)
            except (httpx.HTTPError, TimeoutError, OSError, RuntimeError, ValueError, sqlite3.Error):
                self.health_progress[component] = ("degraded", count)
            await asyncio.sleep(1)

    def probe_sample(self, component):
        from cf_v2.health.components import Sample

        status, count = self.health_progress.get(component, ("unknown", 0))
        if component == "v1_detector":
            upstream_status, _ = self.health_progress.get("upstream", ("unknown", 0))
            if upstream_status != "healthy":
                status = upstream_status
        return Sample(work="idle", status=status, checkpoint=str(count))

    def anchor_probe(self):
        from cf_v2.health.components import Sample

        status = self.evidence.anchor_status
        if status is None:
            return Sample(status="degraded" if self.evidence.anchor_failed else "starting")
        checkpoint, pending, oldest, failed = status
        return Sample(work="busy" if pending else "idle", checkpoint=str(checkpoint), depth=pending,
                      oldest_seconds=oldest, status="degraded" if self.evidence.anchor_failed or failed else "healthy")

    def event(self, route, method, transport, reason):
        self.evidence.report(uuid4().hex, self.settings.mode, route.path if route else "unmatched",
                             method if method in {"GET", "HEAD", "POST", "OPTIONS"} else "OTHER", transport, reason)

    def route_for(self, path, method, ws=False):
        for route in self.routes:
            if (route.transport == "ws") != ws:
                continue
            match = route.match(path)
            if match:
                if method in route.methods or method == "HEAD" and route.methods == ("GET",) and route.transport == "http":
                    return route, match.groupdict()
                raise Denied(405, "gw_route_denied")
        raise Denied(404, "gw_route_denied")

    def framing(self, request):
        scope = request.scope
        raw = scope.get("raw_path", b"")
        headers = scope["headers"]
        if sum(len(key) + len(value) + 4 for key, value in headers) > 32768:
            raise Denied(431, "gw_request_size")
        if (not SAFE_RAW.fullmatch(raw) or raw.decode() != scope["path"] or b"//" in raw
                or any(part in {b".", b".."} for part in raw.split(b"/")) or len(raw) > 2048
                or len(scope["query_string"]) > 8192):
            raise Denied(400, "gw_request_framing")
        counts = Counter(key for key, _ in headers)
        if any(counts[name] > 1 for name in (b"host", b"content-length", b"authorization", b"origin", b"cookie", b"transfer-encoding")):
            raise Denied(400, "gw_request_framing")
        if request.headers.get("host") != urlsplit(self.settings.public_origin).netloc:
            raise Denied(400, "gw_header_policy")
        length = request.headers.get("content-length")
        if length is not None:
            if not re.fullmatch(r"[0-9]{1,12}", length) or counts[b"transfer-encoding"]:
                raise Denied(400, "gw_request_framing")
            if int(length) > MAX_BYTES:
                raise Denied(413, "gw_request_size")

    def origin(self, request, ws=False):
        origin = request.headers.get("origin")
        if (origin is not None or ws) and origin not in self.settings.origins | {self.settings.public_origin}:
            raise Denied(403, "gw_origin_denied")
        return origin

    def authenticate(self, request, route, origin, method):
        required = route.permission is not None or route.schema == "session"
        if not required:
            return None, None
        cookie = request.cookies.get(COOKIE)
        auth = request.headers.get("authorization")
        if cookie is not None and auth is not None:
            raise Denied(400, "gw_request_framing")
        if auth is not None and not auth.startswith("Bearer "):
            raise Denied(401, "gw_auth_invalid")
        if route.schema == "session" or cookie is not None:
            if origin != self.settings.public_origin and (origin is not None or method not in {"GET", "HEAD"}
                                                          or request.headers.get("sec-fetch-site") != "same-origin"):
                raise Denied(403, "gw_origin_denied")
        token = auth[7:] if auth is not None else cookie
        if token is None or route.schema == "session" and auth is None:
            raise Denied(401, "gw_auth_missing")
        try:
            principal = self.settings.credentials.verify(token)
        except CredentialError as exc:
            raise Denied(401, str(exc)) from None
        if route.permission and route.permission not in principal.scopes:
            raise Denied(403, "gw_scope_denied")
        self.budgets.charge(("subject", principal.subject), 120)
        return principal, token

    def common(self, request, method, ws=False):
        self.budgets.charge(("peer", request.client.host if request.client else "unknown"), 120)
        self.framing(request)
        return self.origin(request, ws)

    def headers(self, origin, request_id):
        headers = SECURITY | {"X-Correlation-ID": request_id, "Strict-Transport-Security": "max-age=31536000"}
        if origin in self.settings.origins | {self.settings.public_origin}:
            headers |= {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
        return headers

    def preflight(self, request, origin):
        method = request.headers.get("access-control-request-method", "")
        fields = {name.strip().lower() for name in request.headers.get("access-control-request-headers", "").split(",") if name.strip()}
        try:
            route, _ = self.route_for(request.url.path, method)
        except Denied:
            raise Denied(403, "gw_preflight_denied") from None
        allowed = ALLOW_HEADERS.copy()
        if route.permission is not None:
            allowed.discard("x-api-key")
        if route.transport != "sse":
            allowed.discard("last-event-id")
        if not origin or fields - allowed or route.schema == "session":
            raise Denied(403, "gw_preflight_denied")
        self.budgets.charge(("route", route.path, "OPTIONS"), 600)
        return Response(status_code=204, headers={"Access-Control-Allow-Methods": method,
                                                   "Access-Control-Allow-Headers": ", ".join(sorted(fields))})

    async def body(self, request, limit=MAX_BYTES):
        data = bytearray()
        async with asyncio.timeout(10):
            async for chunk in request.stream():
                if len(data) + len(chunk) > limit:
                    raise Denied(413, "gw_request_size")
                data.extend(chunk)
        return bytes(data)

    async def http(self, request: Request):
        method, route, origin = request.method, None, None
        request_id = uuid4().hex
        try:
            origin = self.common(request, method)
            if method == "OPTIONS":
                response = self.preflight(request, origin)
            else:
                route, params = self.route_for(request.url.path, method)
                self.budgets.charge(("route", route.path, method), 30 if method == "POST" else 600)
                identity, token = self.authenticate(request, route, origin, method)
                if route.path == "/_gateway/healthz":
                    response = JSONResponse({"status": "ok"})
                else:
                    if not self.evidence.healthy and route is not self.coverage_route:
                        raise Denied(503, "gw_evidence_unavailable")
                    if self.http_slots >= 128:
                        raise Denied(429, "gw_capacity_limit")
                    self.http_slots += 1
                    try:
                        response = await self.dispatch(request, route, params, identity, token)
                        if self.health and route.path in {"/detect", "/incidents/detect"}:
                            _, previous = self.health_progress.get("v1_detector", ("unknown", 0))
                            if 200 <= response.status_code < 300:
                                self.health_progress["v1_detector"] = ("healthy", previous + 1)
                            elif response.status_code >= 500:
                                self.health_progress["v1_detector"] = ("degraded", previous)
                    finally:
                        self.http_slots -= 1
        except TimeoutError:
            response = self.error(route, method, Denied(408, "gw_request_timeout"))
        except ClientDisconnect:
            response = self.error(route, method, Denied(400, "gw_request_framing"))
        except Denied as exc:
            response = self.error(route, method, exc)
        for key, value in self.headers(origin, request_id).items():
            if key == "Vary" and key in response.headers:
                value = f"{response.headers[key]}, {value}"
            response.headers[key] = value
        return response

    def error(self, route, method, denied):
        if denied.reason != "gw_evidence_unavailable":
            self.event(route, method, route.transport if route else "http", denied.reason)
        headers = {"Retry-After": "60"} if denied.status == 429 else {}
        if denied.status == 401:
            headers["WWW-Authenticate"] = "Bearer"
        return JSONResponse({"reason": denied.reason}, status_code=denied.status, headers=headers)

    async def dispatch(self, request, route, params, identity, token):
        if route in self.policy_routes:
            from cf_v2.tx_firewall.api import MAX_BODY as POLICY_MAX_BODY

            policy_body = await self.body(request, POLICY_MAX_BODY)
            async with asyncio.timeout(route.deadline):
                return await self.policy_api.dispatch(request, route, params, identity, policy_body)
        data = await self.body(request)
        content_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
        if route.schema in {"verify", "execute", "trigger"} and (content_type != "application/json" or request.headers.get("content-encoding", "identity") != "identity"):
            raise Denied(415, "gw_schema_invalid")
        try:
            validate(route, params, request.scope["query_string"], data)
        except ValueError:
            raise Denied(422, "gw_schema_invalid") from None
        if route is self.coverage_route:
            async with asyncio.timeout(route.deadline):
                payload = await asyncio.to_thread(self.coverage.get)
            return JSONResponse(payload.model_dump(mode="json"))
        if route in (self.threat_route, self.recovery_route):
            from sqlite3 import Error as SQLiteError

            incident = params["incident_id"]
            if not re.fullmatch(r"[A-Za-z0-9._~-]{1,255}", incident):
                raise Denied(422, "gw_schema_invalid")
            if route is self.threat_route and not self.threat.healthy:
                raise Denied(503, "gw_evidence_unavailable")
            service = self.threat if route is self.threat_route else self.recovery
            try:
                async with asyncio.timeout(route.deadline):
                    payload = await asyncio.to_thread(service.get, incident)
            except (SQLiteError, TimeoutError):
                raise Denied(503, "gw_evidence_unavailable") from None
            if payload is None:
                raise Denied(404, "gw_route_denied")
            return JSONResponse(payload, headers={"Cache-Control": "no-store"})
        verdict = discretionary(request.scope["query_string"], data, content_type)
        if verdict:
            if self.settings.mode == "enforce":
                raise Denied(403, verdict)
            self.event(route, request.method, route.transport, verdict)
        if route.schema == "session":
            response = Response(status_code=204)
            max_age = int(identity.deadline - time())
            if max_age <= 0:
                raise Denied(401, "gw_auth_expired")
            response.set_cookie(COOKIE, token, max_age=max_age,
                                expires=datetime.fromtimestamp(identity.deadline, timezone.utc),
                                secure=True, httponly=True, samesite="strict", path="/")
            return response
        from cf_v2.gateway.dashboard import browser_response

        local = browser_response(route.path, policy_enabled=self.policy_api is not None)
        if local is not None:
            return local
        return await self.proxy(request, route, data, identity)

    def target(self, request):
        query = request.scope["query_string"]
        try:
            suffix = "?" + query.decode("ascii") if query else ""
        except UnicodeDecodeError:
            raise Denied(400, "gw_request_framing") from None
        if any(not 33 <= ord(char) <= 126 or char == "#" for char in suffix):
            raise Denied(400, "gw_request_framing")
        return self.settings.upstream + request.scope["raw_path"].decode() + suffix

    async def proxy(self, request, route, data, identity):
        target = self.target(request)
        headers = relay_headers(request.scope["headers"], legacy=route.permission is None)
        if self.stream_key and route.path == "/api/v2/alerts/stream":
            headers.append((b"x-cf-v5-stream", self.stream_key.encode("ascii")))
        timeout = httpx.Timeout(30 if route.transport == "sse" else route.deadline, connect=3)
        upstream = self.client.build_request(request.method, target, headers=headers, content=data, timeout=timeout)
        stream_context = None
        if route.transport == "sse":
            stream_context = self.budgets.streaming(identity.subject)
            await stream_context.__aenter__()
        response = None
        streaming = False
        try:
            async with asyncio.timeout(10 if stream_context else route.deadline):
                response = await self.client.send(upstream, stream=True)
                raw = relay_headers(response.headers.raw, response=True)
                if 400 <= response.status_code < 500:
                    self.event(route, request.method, route.transport, "gw_upstream_rejected")
                if response.status_code >= 500 and route.permission:
                    raise Denied(502, "gw_upstream_unavailable")
                if stream_context and response.status_code == HTTPStatus.OK:
                    if response.headers.get("content-type", "").split(";", 1)[0].lower() != "text/event-stream":
                        raise Denied(502, "gw_upstream_unavailable")
                    result = StreamingResponse(self.sse_body(response, identity, route, stream_context), status_code=200)
                    streaming = True
                else:
                    body = bytearray()
                    async for chunk in response.aiter_raw():
                        body.extend(chunk)
                        if len(body) > MAX_BYTES * 16:
                            raise Denied(502, "gw_upstream_unavailable")
                    result = Response(bytes(body), status_code=response.status_code)
                result.raw_headers = raw
                return result
        except (TimeoutError, httpx.TimeoutException):
            raise Denied(504, "gw_upstream_timeout") from None
        except httpx.HTTPError:
            raise Denied(502, "gw_upstream_unavailable") from None
        finally:
            if not streaming:
                if response is not None:
                    await response.aclose()
                if stream_context:
                    await stream_context.__aexit__(None, None, None)

    async def sse_body(self, response, identity, route, stream_context):
        try:
            async with asyncio.timeout(max(0, identity.deadline - time())):
                async for chunk in response.aiter_raw():
                    yield chunk
        except TimeoutError:
            self.event(route, "GET", "sse", "gw_auth_expired")
        except httpx.HTTPError:
            self.event(route, "GET", "sse", "gw_upstream_unavailable")
        finally:
            await response.aclose()
            await stream_context.__aexit__(None, None, None)

    async def websocket(self, ws):
        route = None
        try:
            origin = self.common(ws, "GET", ws=True)
            route, _ = self.route_for(ws.url.path, "GET", ws=True)
            self.budgets.charge(("route", route.path, "WS"), 600)
            identity, _ = self.authenticate(ws, route, origin, "GET")
            if not self.evidence.healthy:
                raise Denied(503, "gw_evidence_unavailable")
            async with self.budgets.streaming(identity.subject):
                try:
                    async with asyncio.timeout(max(0, identity.deadline - time())):
                        await self.websocket_relay(ws, route)
                except TimeoutError:
                    self.event(route, "GET", "ws", "gw_auth_expired")
                    await ws.close(1008)
        except Denied as exc:
            if exc.reason != "gw_evidence_unavailable":
                self.event(route, "GET", "ws", exc.reason)
            await ws.close(1008)

    async def websocket_relay(self, ws, route):
        target = self.target(ws).replace("http://", "ws://", 1)
        protocols = [name for name in ws.scope.get("subprotocols", ()) if name in route.protocols]
        accepted = False
        try:
            async with connect(target, subprotocols=protocols or None, proxy=None, open_timeout=3, close_timeout=3,
                               max_size=65536, max_queue=4, ping_interval=20, ping_timeout=20) as upstream:
                await ws.accept(subprotocol=upstream.subprotocol)
                accepted = True

                async def to_upstream():
                    while True:
                        message = await ws.receive()
                        if message["type"] == "websocket.disconnect":
                            return
                        value = message.get("text") if message.get("text") is not None else message.get("bytes", b"")
                        if len(value.encode() if isinstance(value, str) else value) > 65536:
                            self.event(route, "GET", "ws", "gw_stream_budget")
                            await ws.close(1009)
                            return
                        await asyncio.wait_for(upstream.send(value), 10)

                async def to_client():
                    async for message in upstream:
                        action = ws.send_text if isinstance(message, str) else ws.send_bytes
                        await asyncio.wait_for(action(message), 10)
                    await ws.close(upstream.close_code or 1000)

                tasks = [asyncio.create_task(to_upstream()), asyncio.create_task(to_client())]
                try:
                    done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        task.result()
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        except (WebSocketDisconnect, ConnectionClosed):
            if accepted:
                with suppress(RuntimeError):
                    await ws.close(1011)
        except (OSError, WebSocketException, TimeoutError):
            self.event(route, "GET", "ws", "gw_upstream_unavailable")
            await ws.close(1011 if accepted else 1008)


class HTTPDispatch:
    def __init__(self, dispatch):
        self.dispatch = dispatch

    async def __call__(self, scope, receive, send):
        await self.dispatch(scope, receive, send)
