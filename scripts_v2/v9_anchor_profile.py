"""Phase timing for the original Slice 5 loopback overhead fixture."""

import asyncio
import json
import os
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from pathlib import Path
from statistics import median
from time import monotonic, thread_time

import httpx
import pytest
from requests import Session

from cf_v2.tx_firewall.anchor import AnchorWorker, PolicyTransport
from cf_v2.tx_firewall.journal import DecisionJournal
from cf_v2.tx_firewall.proxy import LocalUpstream


@pytest.fixture(autouse=True)
def timings(request, monkeypatch):
    if request.node.name != 'test_anchor_background_read_overhead':
        yield
        return
    client_spans = []
    worker_spans = []
    loop_lags = []
    pressure_path = Path('/proc/pressure/cpu')
    pressure_before = pressure_path.read_text().strip() if pressure_path.is_file() else None
    methods = Counter()
    control = os.environ.get('CF_V9_PROFILE_IDLE_CONTROL') == '1'
    fixture_states = iter(('prepared', 'submitted', 'included'))
    active_request = ContextVar('proxy profile request', default=None)
    active_worker = ContextVar('anchor profile worker', default=False)
    post, exchange = httpx.AsyncClient.post, LocalUpstream.exchange
    step, writer, send = AnchorWorker.step, DecisionJournal._write, Session.send
    async_send = httpx.AsyncClient.send

    async def trace_client(self, request, *args, **kwargs):
        spans = active_request.get()
        if spans is not None and self.base_url.port != 18546:
            async def trace(name, _info):
                spans.setdefault('trace', {})[name] = monotonic()

            request.extensions['trace'] = trace
        return await async_send(self, request, *args, **kwargs)

    def metric(label, start, cpu):
        worker_spans.append((label, start, monotonic(), thread_time() - cpu))

    @wraps(post)
    async def proxy_request(self, url, *args, **kwargs):
        if self.base_url.port != 18546 or kwargs.get('json', {}).get('method') != 'eth_blockNumber':
            return await post(self, url, *args, **kwargs)
        spans = {}
        token = active_request.set(spans)
        start = monotonic()
        loop = asyncio.get_running_loop()
        scheduled = loop.time() + .005

        def probe():
            loop_lags.append((monotonic(), max(0, loop.time() - scheduled)))

        handle = loop.call_at(scheduled, probe)
        try:
            return await post(self, url, *args, **kwargs)
        finally:
            handle.cancel()
            active_request.reset(token)
            client_spans.append((start, monotonic(), spans))

    @wraps(exchange)
    async def rpc(self, *args, **kwargs):
        spans = active_request.get()
        start = monotonic()
        try:
            return await exchange(self, *args, **kwargs)
        finally:
            if spans is not None:
                spans['rpc'] = monotonic() - start

    @wraps(step)
    def worker_step(self):
        if control:
            return next(fixture_states)
        token = active_worker.set(True)
        start, cpu = monotonic(), thread_time()
        try:
            return step(self)
        finally:
            metric('step', start, cpu)
            active_worker.reset(token)

    @wraps(send)
    def worker_rpc(self, prepared, *args, **kwargs):
        if not active_worker.get():
            return send(self, prepared, *args, **kwargs)
        payload = json.loads(prepared.body)
        methods.update(item['method'] for item in (payload if isinstance(payload, list) else [payload]))
        start, cpu = monotonic(), thread_time()
        try:
            return send(self, prepared, *args, **kwargs)
        finally:
            metric('worker_rpc', start, cpu)

    @contextmanager
    def journal_write(self):
        if not active_worker.get():
            with writer(self) as db:
                yield db
            return
        start, cpu = monotonic(), thread_time()
        with writer(self) as db:
            metric('sqlite_admission', start, cpu)
            start, cpu = monotonic(), thread_time()
            yield db
        metric('sqlite_body_and_commit', start, cpu)

    def phase(method):
        original = getattr(PolicyTransport, method)

        @wraps(original)
        def measured(self, *args, **kwargs):
            start, cpu = monotonic(), thread_time()
            try:
                return original(self, *args, **kwargs)
            finally:
                metric(method, start, cpu)
        return measured

    monkeypatch.setattr(httpx.AsyncClient, 'post', proxy_request)
    monkeypatch.setattr(httpx.AsyncClient, 'send', trace_client)
    monkeypatch.setattr(LocalUpstream, 'exchange', rpc)
    monkeypatch.setattr(AnchorWorker, 'step', worker_step)
    monkeypatch.setattr(DecisionJournal, '_write', journal_write)
    monkeypatch.setattr(Session, 'send', worker_rpc)
    for name in ('prepare', 'sample', 'publish', 'receipt'):
        monkeypatch.setattr(PolicyTransport, name, phase(name))
    yield
    if pressure_before is not None:
        print(f'PROFILE CPU pressure before={pressure_before!r} after={pressure_path.read_text().strip()!r}')
    print(f'PROFILE diagnostic_idle_control={control} worker_rpc_methods={dict(sorted(methods.items()))}')
    for phase_name in sorted({item[0] for item in worker_spans}):
        spans = [(end - start, cpu) for name, start, end, cpu in worker_spans if name == phase_name]
        print(f'PROFILE {phase_name}: n={len(spans)} wall_total_ms={1e3*sum(wall for wall, _ in spans):.3f} '
              f'wall_max_ms={1e3*max(wall for wall, _ in spans):.3f} cpu_total_ms={1e3*sum(cpu for _, cpu in spans):.3f}')
    if len(client_spans) == 80:
        base, concurrent = client_spans[:40], client_spans[40:]
        items = sorted(zip(base, concurrent, strict=True), key=lambda pair: (pair[1][1] - pair[1][0]) -
                       (pair[0][1] - pair[0][0]))
        for label, span in (('control', base), ('anchoring', concurrent)):
            print(f'PROFILE {label}: median_rpc_ms={1e3*median(row[2]["rpc"] for row in span):.3f}')
            connects = sum('connection.connect_tcp.started' in row[2].get('trace', {}) for row in span)
            print(f'PROFILE {label}: new_proxy_tcp_connections={connects}')
        for idle, busy in items[-3:][::-1]:
            overlap = sorted({name for name, start, end, _ in worker_spans
                              if start < busy[1] and end > busy[0]})
            print(f'PROFILE tail: idle_total_ms={1e3*(idle[1]-idle[0]):.3f} '
                  f'busy_total_ms={1e3*(busy[1]-busy[0]):.3f} idle_rpc_ms={1e3*idle[2]["rpc"]:.3f} '
                  f'busy_rpc_ms={1e3*busy[2]["rpc"]:.3f} overlaps={",".join(overlap)}')
            trace = busy[2].get('trace', {})
            started = trace.get('http11.receive_response_headers.started')
            finished = trace.get('http11.receive_response_headers.complete')
            headers_ms = 1e3 * (finished - started) if started is not None and finished is not None else None
            lag = max((lag for when, lag in loop_lags if busy[0] <= when <= busy[1]), default=0)
            print(f'PROFILE tail phase: header_wait_ms={headers_ms} max_timer_lag_ms={1e3*lag:.3f}')
