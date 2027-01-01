"""Trace correlation and journal admission in one unchanged anchoring arm."""

import asyncio
import json
import os
from dataclasses import replace
from pathlib import Path
from time import monotonic_ns

from eth_account import Account

from cf_v2.tx_firewall.decoder import SEND_METHODS
from cf_v2.tx_firewall.journal import DecisionJournal
from cf_v2.tx_firewall.proxy import MonitorProxy
from integration_v2.test_v9_experimental_matched import arm, workload
from integration_v2.test_v9_local import live, local_node, rpc  # noqa: F401
from tests_v2.test_v9_rules import ENROLL


def test_matched_decisions(live, tmp_path, monkeypatch):  # noqa: F811
    output = Path(os.environ['CF_V9_ORIGINAL_DIAGNOSTIC'])
    node = live.node
    managed = tuple(node.eth.accounts[1:9])
    signers = tuple(Account.from_key((1001 + index).to_bytes(32, 'big')) for index in range(8))
    for account in signers:
        rpc(node, 'hardhat_setBalance', (account.address, hex(10**20)))
    accounts = frozenset(address.lower() for address in node.eth.accounts)
    enrolled = replace(ENROLL, genesis=live.journal.scope['genesis'], managed=accounts,
                       senders=accounts | frozenset(account.address.lower() for account in signers))
    entries = {}
    proxy = None
    member = MonitorProxy._member
    append = DecisionJournal.append

    async def trace_member(app, request, correlation, *args):
        nonlocal proxy
        if request['method'] in SEND_METHODS:
            proxy = app
            entries[correlation] = {'id': request['id'], 'method': request['method']}
        return await member(app, request, correlation, *args)

    def trace_append(journal, observation, *args, **kwargs):
        row = entries[observation['correlation']]
        before = monotonic_ns()
        try:
            record = append(journal, observation, *args, **kwargs)
            row['position'] = record['position']
            row['outcome'] = record['transport_outcome']
            return record
        except Exception as error:
            row['append_error'] = type(error).__name__
            row['sqlite_error'] = getattr(error, 'sqlite_errorname', None)
            if type(error).__name__ == 'JournalUnavailable':
                row['journal_error'] = str(error)
            raise
        finally:
            row['append_ms'] = (monotonic_ns() - before) / 1e6

    monkeypatch.setattr(MonitorProxy, '_member', trace_member)
    monkeypatch.setattr(DecisionJournal, 'append', trace_append)
    try:
        _, audit = asyncio.run(arm(live, 'anchoring', 1, 50, tuple(workload(managed, signers, 450)), enrolled,
                                    tmp_path / 'anchoring.sqlite', output / 'anchoring.json', False))
        assert audit['decisions'] == audit['expected_decisions'] == audit['finalized'] == 224
        assert audit['canonical_submissions'] == 224 and audit['gaps'] == 0
        assert {row['position'] for row in entries.values()} == set(range(1, 225)) and len(entries) == 224
    finally:
        with (output / 'correlation.json').open('x', encoding='utf-8') as stream:
            json.dump({'entries': entries, 'proxy_counts': dict(proxy.metrics) if proxy else None}, stream)
