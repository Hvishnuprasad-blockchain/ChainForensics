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
    mode = os.environ.get('CF_V9_DIAGNOSTIC_MODE')
    if mode not in (None, 'baseline', 'split_reads', 'thread_affinity'):
        raise ValueError('Unknown diagnostic mode')
    trace_path = os.environ.get('CF_V9_NODE_TRACE')
    if mode and not trace_path:
        raise ValueError('Aligned diagnostics require node timing')
    proc_sched = Path('/proc/thread-self/schedstat')
    client_spans = []
    worker_spans = []
    worker_records = []
    rpc_records = []
    instrumentation_ms = []
    loop_affinity = os.sched_getaffinity(0) if mode == 'thread_affinity' else None

    def scheduler():
        mark = monotonic()
        running, queued, *_ = proc_sched.read_text().split()
        instrumentation_ms.append((monotonic() - mark) * 1000)
        return int(running), int(queued)

    def thread_delta(before, after):
        return [(last - first) / 1e6 for first, last in zip(before, after, strict=True)]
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
            if mode:
                request.headers['x-cf-v9-profile'] = spans['tag']
        return await async_send(self, request, *args, **kwargs)

    def metric(label, start, cpu):
        worker_spans.append((label, start, monotonic(), thread_time() - cpu))

    @wraps(post)
    async def proxy_request(self, url, *args, **kwargs):
        if self.base_url.port != 18546 or kwargs.get('json', {}).get('method') != 'eth_blockNumber':
            return await post(self, url, *args, **kwargs)
        if loop_affinity is not None and not client_spans:
            os.sched_setaffinity(0, {min(loop_affinity)})
        spans = {'tag': f'p{len(client_spans)}'}
        sched_start = scheduler() if mode else None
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
            end = monotonic()
            if mode:
                spans['thread_ms'] = thread_delta(sched_start, scheduler())
            client_spans.append((start, end, spans))

    @wraps(exchange)
    async def rpc(self, *args, **kwargs):
        spans = active_request.get()
        start = monotonic()
        try:
            return await exchange(self, *args, **kwargs)
        finally:
            if spans is not None:
                spans['rpc'] = monotonic() - start
                spans['proxy_rpc'] = (start, monotonic())

    @wraps(step)
    def worker_step(self):
        if control:
            return next(fixture_states)
        token = active_worker.set(True)
        affinity = os.sched_getaffinity(0) if mode == 'thread_affinity' else None
        if affinity is not None:
            os.sched_setaffinity(0, {max(loop_affinity)})
        sched_start = scheduler() if mode else None
        start, cpu = monotonic(), thread_time()
        state = None
        try:
            state = step(self)
            return state
        finally:
            end = monotonic()
            if mode:
                worker_records.append({
                    'state': state, 'start': start, 'end': end,
                    'thread_ms': thread_delta(sched_start, scheduler()),
                })
            if affinity is not None:
                os.sched_setaffinity(0, affinity)
            metric('step', start, cpu)
            active_worker.reset(token)

    @wraps(send)
    def worker_rpc(self, prepared, *args, **kwargs):
        if not active_worker.get():
            return send(self, prepared, *args, **kwargs)
        payload = json.loads(prepared.body)
        labels = [item['method'] for item in (payload if isinstance(payload, list) else [payload])]
        methods.update(labels)
        tag = f'w{len(rpc_records)}'
        if mode:
            prepared.headers['x-cf-v9-profile'] = tag
        start, cpu = monotonic(), thread_time()
        try:
            return send(self, prepared, *args, **kwargs)
        finally:
            if mode:
                rpc_records.append((tag, start, monotonic(), labels))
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
    if mode == 'split_reads':
        read_batch = PolicyTransport._read_batch

        @wraps(read_batch)
        def split_reads(self, calls):
            if len(calls) <= 3:
                return read_batch(self, calls)
            # Keep the same members, validation and order, with a smaller node work unit.
            return read_batch(self, calls[:3]) + read_batch(self, calls[3:])

        monkeypatch.setattr(PolicyTransport, '_read_batch', split_reads)
    try:
        yield
    finally:
        if loop_affinity is not None:
            os.sched_setaffinity(0, loop_affinity)
    if mode:
        aligned_metrics(trace_path, mode, client_spans, worker_records, rpc_records,
                        worker_spans, loop_lags, instrumentation_ms)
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


def aligned_metrics(trace_path, mode, client_spans, worker_records, rpc_records,
                    worker_spans, loop_lags, instrumentation_ms):
    from math import ceil

    trace_file = Path(trace_path)
    records = [json.loads(line) for line in trace_file.read_text().splitlines()] if trace_file.exists() else []
    by_tag = {row['tag']: row for row in records}
    rows = []
    for start, end, span in client_spans:
        node = by_tag.get(span['tag'])
        trace = span.get('trace', {})
        sent = trace.get('http11.send_request_body.complete')
        resumed = trace.get('http11.receive_response_headers.complete')
        row = {
            'tag': span['tag'], 'start': start, 'end': end, 'proxy_send': sent, 'proxy_resume': resumed,
            'total_ms': (end - start) * 1000, 'python_runqueue_ms': span['thread_ms'][1],
            'timer_lag_ms': 1e3 * max((lag for when, lag in loop_lags if start <= when <= end), default=0),
        }
        if node:
            row.update(node_start=node['start'], node_end=node['end'],
                       node_ms=(node['end'] - node['start']) * 1000, node_runqueue_ms=node['runqueue_ms'])
            if sent is not None and resumed is not None:
                row.update(to_node_ms=(node['start'] - sent) * 1000,
                           from_node_ms=(resumed - node['end']) * 1000)
        rows.append(row)
    active = rows[40:]
    steps = [row | {'overlaps_samples': bool(active and row['start'] < active[-1]['end']
                                            and row['end'] > active[0]['start']),
                    'contained_in_samples': bool(active and row['start'] >= active[0]['start']
                                                 and row['end'] <= active[-1]['end'])}
             for row in worker_records]
    aligned = {
        'mode': mode, 'client': rows, 'worker_steps': steps, 'worker_rpc': rpc_records,
        'worker_phases': worker_spans, 'loop_lag': loop_lags,
    }
    print('PROFILE aligned raw=' + json.dumps(aligned, separators=(',', ':')))
    print(f'PROFILE alignment mode={mode} proxy={sum("node_ms" in row for row in rows)}/{len(rows)} '
          f'worker={sum(tag in by_tag for tag, *_ in rpc_records)}/{len(rpc_records)} '
          f'node_records={len(records)} unique_tags={len(by_tag)} '
          f'phases={[(row["state"], row["overlaps_samples"], row["contained_in_samples"]) for row in steps]}')
    if instrumentation_ms and records:
        hook_ms = [row['entry_hook_ms'] + row['exit_sample_ms'] for row in records]
        print(f'PROFILE timing sampling overhead median_ms python_sched={median(instrumentation_ms):.3f} '
              f'node_hooks={median(hook_ms):.3f} node_hooks_max={max(hook_ms):.3f}')
    if len(rows) == 80:
        pairs = sorted(zip(rows[:40], active, strict=True),
                       key=lambda pair: pair[1]['total_ms'] - pair[0]['total_ms'])
        fields = ('total_ms', 'node_ms', 'to_node_ms', 'from_node_ms', 'python_runqueue_ms',
                  'node_runqueue_ms', 'timer_lag_ms')
        for rank in (ceil(.95 * 40), 39, 40):
            idle, busy = pairs[rank - 1]
            metrics = {key: round(busy[key] - idle[key], 3) for key in fields if key in busy and key in idle}
            print(f'PROFILE rank={rank} tag={busy["tag"]} paired_delta_ms={metrics}')
