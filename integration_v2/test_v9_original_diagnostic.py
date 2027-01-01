"""One representative run of the previously failing matched latency arms."""

import asyncio
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from eth_account import Account

from integration_v2.test_v9_experimental_matched import arm, distribution, workload
from integration_v2.test_v9_local import live, local_node, rpc  # noqa: F401
from tests_v2.test_v9_rules import ENROLL


@pytest.mark.skipif(not os.environ.get('CF_V9_ORIGINAL_DIAGNOSTIC'), reason='Explicit bounded latency diagnostic')
def test_retained_performance_readiness(live, tmp_path):  # noqa: F811
    output = Path(os.environ['CF_V9_ORIGINAL_DIAGNOSTIC'])
    node = live.node
    managed = tuple(node.eth.accounts[1:9])
    signers = tuple(Account.from_key((1001 + index).to_bytes(32, 'big')) for index in range(8))
    for account in signers:
        rpc(node, 'hardhat_setBalance', (account.address, hex(10**20)))
    enrolled = replace(ENROLL, genesis=live.journal.scope['genesis'],
                       managed=frozenset(account.lower() for account in node.eth.accounts),
                       senders=frozenset(account.address.lower() for account in signers)
                       | frozenset(account.lower() for account in node.eth.accounts))
    warmups, timed = 50, 400
    inputs = tuple(workload(managed, signers, warmups + timed))
    samples = {}
    report = {'concurrency': 1, 'warmups': warmups, 'timed_per_arm': timed, 'runs': 1, 'qualification': False}
    comparisons = [('monitor', 'direct'), ('anchoring', 'monitor')]
    if os.environ.get('CF_V9_DIAGNOSTIC_ENFORCE') == '1':
        comparisons.append(('enforce', 'direct'))
    for mode in ('direct', *(measured for measured, _ in comparisons)):
        snapshot = rpc(node, 'evm_snapshot')
        try:
            rows, audit = asyncio.run(arm(live, mode, 1, warmups, inputs, enrolled,
                                          tmp_path / f'{mode}.sqlite', output / f'{mode}.json', False))
            samples[mode] = rows[warmups:]
            with (output / f'{mode}.audit.json').open('x') as stream:
                json.dump(audit, stream)
        finally:
            assert rpc(node, 'evm_revert', (snapshot,)) is True

    for mode, reference in comparisons:
        pairs = tuple(zip(samples[mode], samples[reference], strict=True))
        assert all(current['id'] == base['id'] for current, base in pairs)
        report[mode] = {'added_ms': distribution([current['elapsed_ms'] - base['elapsed_ms']
                                                   for current, base in pairs]),
                        'raw_ms': distribution([item['elapsed_ms'] for item in samples[mode]]),
                        'errors': sum(not item['ok'] for item in samples[mode]),
                        'added_by_method_ms': {
                            method: distribution([current['elapsed_ms'] - base['elapsed_ms'] for current, base in pairs
                                                  if current['method'] == method])
                            for method in ('eth_blockNumber', 'eth_sendTransaction', 'eth_sendRawTransaction')
                        }}
    with (output / 'summary.json').open('x') as stream:
        json.dump(report, stream, indent=2)
    print(json.dumps(report))
