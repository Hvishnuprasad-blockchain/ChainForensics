"""Measure enforcement and anchoring stages in one matched-size diagnostic."""

import asyncio
import json
import os
from contextvars import ContextVar
from dataclasses import replace
from functools import wraps
from pathlib import Path
from threading import get_ident
from time import monotonic_ns, thread_time_ns

from eth_account import Account

from cf_v2.tx_firewall.anchor import AnchorWorker, PolicyTransport
from cf_v2.tx_firewall.enforce import EnforceProxy
from cf_v2.tx_firewall.journal import DecisionJournal
from cf_v2.tx_firewall.proxy import LocalUpstream
from integration_v2.test_v9_experimental_matched import arm, workload
from integration_v2.test_v9_local import live, local_node, rpc  # noqa: F401
from tests_v2.test_v9_rules import ENROLL


def test_components(live, tmp_path, monkeypatch):  # noqa: F811
    out = Path(os.environ['CF_V9_ORIGINAL_DIAGNOSTIC'])
    node = live.node
    managed = tuple(node.eth.accounts[1:9])
    signers = tuple(Account.from_key((1001 + index).to_bytes(32, 'big')) for index in range(8))
    for account in signers:
        rpc(node, 'hardhat_setBalance', (account.address, hex(10**20)))
    accounts = frozenset(address.lower() for address in node.eth.accounts)
    enrolled = replace(ENROLL, genesis=live.journal.scope['genesis'], managed=accounts,
                       senders=accounts | frozenset(account.address.lower() for account in signers))
    trace = []
    request_context = ContextVar('request_context', default=None)
    mode = None

    def capture(label, begin, cpu=None, outcome=None):
        end = monotonic_ns()
        trace.append({'arm': mode, 'label': label, 'request': request_context.get(), 'thread': get_ident(),
                      'start_ns': begin, 'elapsed_ms': (end - begin) / 1e6,
                      'cpu_ms': None if cpu is None else (thread_time_ns() - cpu) / 1e6, 'outcome': outcome})

    def trace_sync(cls, method):
        original = getattr(cls, method)

        @wraps(original)
        def measured(instance, *args, **kwargs):
            begin, cpu = monotonic_ns(), thread_time_ns()
            result = None
            try:
                result = original(instance, *args, **kwargs)
                return result
            finally:
                name = args[1] if method == 'dispatch_event' else method
                capture(name, begin, cpu, result if method == 'step' else None)

        monkeypatch.setattr(cls, method, measured)

    for cls, methods in ((EnforceProxy, ('_authorized', '_anchor_held')),
                         (DecisionJournal, ('append', 'dispatch_event')),
                         (AnchorWorker, ('step', '_rows', '_check_final', '_included', '_advance', '_send')),
                         (PolicyTransport, ('sample', 'publish', 'receipt'))):
        for method in methods:
            trace_sync(cls, method)

    enforce = EnforceProxy._enforce
    read = LocalUpstream.read

    async def measured_enforce(app, request, *args, **kwargs):
        token = request_context.set(request['id'])
        begin = monotonic_ns()
        try:
            return await enforce(app, request, *args, **kwargs)
        finally:
            capture(request['method'], begin)
            request_context.reset(token)

    async def measured_read(upstream, method, params, deadline):
        begin = monotonic_ns()
        try:
            return await read(upstream, method, params, deadline)
        finally:
            label = f'{method}:{"latest" if params and params[0] == "latest" else "pinned"}'
            capture(label, begin)

    monkeypatch.setattr(EnforceProxy, '_enforce', measured_enforce)
    monkeypatch.setattr(LocalUpstream, 'read', measured_read)
    try:
        for mode in ('enforce', 'anchoring'):
            snapshot = rpc(node, 'evm_snapshot')
            try:
                _, audit = asyncio.run(arm(live, mode, 1, 50, tuple(workload(managed, signers, 450)), enrolled,
                                           tmp_path / f'{mode}.sqlite', out / f'{mode}.json', False))
                (out / f'{mode}.audit.json').write_text(json.dumps(audit))
            finally:
                assert rpc(node, 'evm_revert', (snapshot,)) is True
    finally:
        with (out / 'components.jsonl').open('x', encoding='utf-8') as stream:
            for row in trace:
                stream.write(json.dumps(row) + '\n')
