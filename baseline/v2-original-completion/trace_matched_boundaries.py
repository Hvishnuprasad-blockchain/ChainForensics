"""One instrumented matched diagnostic, using the existing workload and latency boundaries."""

import json
import os
from contextvars import ContextVar
from pathlib import Path
from time import monotonic_ns

import httpx

from cf_v2.tx_firewall.proxy import MonitorProxy
from integration_v2 import test_v9_original_diagnostic as pilot
from integration_v2 import test_v9_experimental_matched as matched
from integration_v2.test_v9_experimental_matched import distribution
from integration_v2.test_v9_local import live, local_node  # noqa: F401

HEADER = b'x-cf-diagnostic-id'
NODE_HEADER = 'x-cf-v9-profile'


def test_matched_boundaries(live, tmp_path, monkeypatch):  # noqa: F811
    output = Path(os.environ['CF_V9_ORIGINAL_DIAGNOSTIC'])
    samples = {}
    active = None
    current = None
    measuring = ContextVar('measuring', default=False)
    in_proxy = ContextVar('in_proxy', default=None)
    original_arm = pilot.arm
    original_post = httpx.AsyncClient.post
    original_send = httpx.AsyncClient.send
    original_call = MonitorProxy.__call__
    original_replay = matched.replay

    async def arm(chain, mode, *args, **kwargs):
        nonlocal active, current
        current = mode
        active = samples[mode] = {}
        return await original_arm(chain, mode, *args, **kwargs)

    def trace(row, prefix):
        async def mark(event, _):
            if event.startswith(('http11.', 'connection.')):
                row[f'{prefix}_{event}'] = monotonic_ns()
        return mark

    async def replay(*args, **kwargs):
        token = measuring.set(True)
        try:
            return await original_replay(*args, **kwargs)
        finally:
            measuring.reset(token)

    async def post(client, url, *, json=None, **kwargs):
        if not measuring.get():
            return await original_post(client, url, json=json, **kwargs)
        identity = json['id']
        prefix, offset = {'direct': ('p', 0), 'monitor': ('w', 0), 'anchoring': ('p', 450),
                          'enforce': ('w', 450)}[current]
        tag = f'{prefix}{identity + offset}'
        row = active[identity] = {'client_begin': monotonic_ns(), 'node_tag': tag}
        headers = {HEADER.decode(): str(identity)}
        if current == 'direct':
            headers[NODE_HEADER] = tag
        try:
            return await original_post(client, url, json=json, headers=headers,
                                       extensions={'trace': trace(row, 'front')}, **kwargs)
        finally:
            row['client_end'] = monotonic_ns()

    async def send(client, request, *args, **kwargs):
        row = in_proxy.get()
        if row is not None and (current != 'enforce' or json.loads(request.content)['id'] == row['request_id']):
            row['upstream_begin'] = monotonic_ns()
            request.extensions['trace'] = trace(row, 'back')
            request.headers[NODE_HEADER] = row['node_tag']
        return await original_send(client, request, *args, **kwargs)

    async def call(proxy, scope, receive, respond):
        label = dict(scope.get('headers', ())).get(HEADER)
        if label is None:
            return await original_call(proxy, scope, receive, respond)
        row = active[int(label)]
        row['request_id'] = int(label)
        row['proxy_begin'] = monotonic_ns()
        context = in_proxy.set(row)

        async def body():
            event = await receive()
            if event['type'] == 'http.request' and not event.get('more_body'):
                row['proxy_body'] = monotonic_ns()
            return event

        async def response(event):
            if event['type'] == 'http.response.body' and not event.get('more_body'):
                row['proxy_response'] = monotonic_ns()
            await respond(event)

        try:
            return await original_call(proxy, scope, body, response)
        finally:
            in_proxy.reset(context)

    monkeypatch.setattr(pilot, 'arm', arm)
    monkeypatch.setattr(matched, 'replay', replay)
    monkeypatch.setattr(httpx.AsyncClient, 'post', post)
    monkeypatch.setattr(httpx.AsyncClient, 'send', send)
    monkeypatch.setattr(MonitorProxy, '__call__', call)
    try:
        pilot.test_retained_performance_readiness(live, tmp_path)
    finally:
        with (output / 'boundary-samples.json').open('x') as stream:
            json.dump(samples, stream)

    with Path(os.environ['CF_V9_NODE_TRACE']).open() as stream:
        node_rows = [json.loads(line) for line in stream]
    by_tag = {row['tag']: row for row in node_rows}
    assert len(by_tag) == len(node_rows) == len(samples) * 450
    summary = {}
    for arm_name, rows in samples.items():
        edges = [('client_begin', 'client_end'), ('front_http11.send_request_body.complete',
                                                  'front_http11.receive_response_headers.complete'),
                 ('front_http11.receive_response_body.started', 'front_http11.receive_response_body.complete')]
        if arm_name != 'direct':
            edges += [('client_begin', 'proxy_begin'), ('proxy_begin', 'proxy_body'),
                      ('proxy_body', 'upstream_begin'), ('upstream_begin', 'back_http11.send_request_body.complete'),
                      ('back_http11.send_request_body.complete', 'back_http11.receive_response_headers.complete'),
                      ('back_http11.receive_response_headers.complete', 'proxy_response'),
                      ('proxy_response', 'client_end')]
        assert len(rows) == 450
        summary[arm_name] = {f'{start} -> {end}': distribution([
            (row[end] - row[start]) / 1_000_000 for row in list(rows.values())[50:]
        ]) for start, end in edges}
        summary[arm_name]['node_handler_ms'] = distribution([
            (by_tag[row['node_tag']]['end'] - by_tag[row['node_tag']]['start']) * 1000
            for row in list(rows.values())[50:]
        ])
        summary[arm_name]['node_runqueue_ms'] = distribution([
            by_tag[row['node_tag']]['runqueue_ms'] for row in list(rows.values())[50:]
        ])
    with (output / 'boundary-summary.json').open('x') as stream:
        json.dump(summary, stream, indent=2)
