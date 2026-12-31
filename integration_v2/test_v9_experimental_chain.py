"""Real local-chain trials and 16-way approval redemption fixtures for the amended gate."""

import pytest

from integration_v2.test_local_ledger import local_node  # noqa: F401
from integration_v2.test_v9_local import live, rpc  # noqa: F401
from integration_v2.test_v9_local import test_actual_chain_anchor_recovery_and_canonical_fork as recovery_case
from tests_v2.test_v9_approval import system  # noqa: F401
from tests_v2.test_v9_approval import test_sixteen_parallel_redemptions_and_restart as redemption_case
from tests_v2.test_v9_journal import record


@pytest.mark.parametrize('trial', range(32))
def test_parallel_approval_redemption(system, trial):  # noqa: F811
    redemption_case(system)
    print(f'redemption_trial={trial} concurrency=16')


@pytest.mark.parametrize('trial', range(24))
def test_canonical_local_chain(live, monkeypatch, trial):  # noqa: F811
    if trial >= 16:
        recovery_case(live, monkeypatch)
        print(f'actual_chain_trial={trial} condition=lost_ack_and_provisional_fork')
        return

    items = []
    for position in range(1, 2 + trial % 2):
        decision = record(live, f'v9-final-{trial}-{position}', critical=True)
        items.append(decision)
        for status in ('prepared', 'submitted', 'included'):
            assert live.worker.step() == status
        rpc(live.node, 'hardhat_mine', ['0x2'])
        assert live.worker.step() == 'finalized'

    assert live.worker.step() == 'idle'
    assert live.worker.health()['pending'] == 0
    events = live.ledger.events.DecisionAnchored().get_logs(from_block=0)
    assert len(events) == len(items) and len({event['transactionHash'] for event in events}) == len(events)
    for position, (event, item) in enumerate(zip(events, items, strict=True), 1):
        assert event['args']['position'] == position
        digest = event['args']['evidence']
        assert (digest['hi'] + digest['lo']).hex() == item['digest'].split(':')[1]
        assert live.node.eth.get_block(event['blockNumber'])['hash'] == event['blockHash']
    print(f'actual_chain_trial={trial} condition=healthy canonical_records={len(events)}')

