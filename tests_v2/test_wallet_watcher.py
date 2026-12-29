"""Deterministic wallet ingestion, policy, and recovery fixtures."""

from collections import Counter

import pytest
from eth_utils import event_signature_to_log_topic
from web3 import Web3

from cf_v2.wallet_detectors import APPROVAL, APPROVAL_FOR_ALL, MAX_ALLOWANCE, TRANSFER, WalletDetectors
from cf_v2.wallet_watcher import Unavailable, WalletWatcher, WatchConfig, event_for

OWNER = "0x" + "12" * 20
LEGITIMATE = "0xaabb" + "3" * 32 + "ccdd"
LOOKALIKE = "0xaabb" + "4" * 32 + "ccdd"
NEAR_MISS = "0xaabb" + "4" * 32 + "ccde"
ORDINARY = "0x" + "78" * 20
TOKEN = "0x" + "99" * 20
NFT = "0x" + "11" * 20


def hashed(number):
    return f"0x{number:064x}"


def block(height, branch=0, parent=None, transactions=()):
    return {"number": height, "hash": hashed(height + branch), "parentHash": hashed(
        height - 1 + branch if parent is None else parent
    ), "timestamp": 10000 + height, "transactions": transactions}


class FixtureRPC:
    def __init__(self):
        self.blocks = [block(height, parent=0 if height == 0 else None) for height in range(6)]
        self.receipts = {}
        self.offline = False
        self.identity = 1

    def chain_id(self):
        return self.identity

    def height(self):
        return len(self.blocks) - 1

    def block(self, height, full=False):
        if self.offline:
            raise Unavailable("wallet_rpc_unavailable")
        return self.blocks[height]

    def receipt(self, tx):
        return self.receipts[tx]


def config(**changes):
    return WatchConfig.model_validate({
        "chain_id": 1, "genesis": hashed(0), "confirmations": 2,
        "watched": {OWNER: {}}, **changes,
    })


def history(watcher):
    with watcher.write() as db:
        return [tuple(row) for row in db.execute("SELECT chain,height,epoch,blocked FROM wallet_cursor ORDER BY chain")]


def observations(watcher):
    items = []
    watcher.deliver(items.append)
    return items


def detect(chain, item, state):
    state["count"] = state.get("count", 0) + 1
    return [event_for(chain, item, OWNER, "fixture", "info", tx=hashed(item["number"]), position=index)
            for index in (0, 1)]


def test_checkpoint_confirmation_restart_and_outage(tmp_path):
    rpc = FixtureRPC()
    path = tmp_path / "wallet.sqlite3"
    watcher = WalletWatcher(path, config(), rpc, detect)
    watcher.step()
    assert history(watcher) == [(watcher.chain, 4, 0, 0)]
    seen = observations(watcher)
    assert len({event.id for event in seen}) == 8
    restarted = WalletWatcher(path, config(), rpc, detect)
    rpc.offline = True
    with pytest.raises(Unavailable, match="rpc_unavailable"):
        restarted.step()
    assert history(restarted) == history(watcher)
    rpc.offline = False
    rpc.blocks.append(block(6))
    restarted.step()
    assert {event.details.block_number for event in observations(restarted)} == {5}
    assert observations(restarted) == []


def test_corrections_and_restoration_after_reorg(tmp_path):
    rpc = FixtureRPC()
    path = tmp_path / "wallet.sqlite3"
    watcher = WalletWatcher(path, config(), rpc, detect)
    watcher.step()
    before = {event.id for event in observations(watcher) if event.details.block_number >= 3}
    rpc.blocks[3:] = [block(3, 100, 2), block(4, 100), block(5, 100)]
    watcher.step()
    assert history(watcher) == [(watcher.chain, 4, 1, 0)]
    corrections = observations(watcher)
    assert Counter(event.type for event in corrections) == {
        "wallet_observation_orphaned": 4, "wallet_observation_restored": 4,
    }
    assert {event.details.related_event for event in corrections} == before
    watcher.step()
    assert observations(watcher) == []


def test_deep_reorg_blocks_checkpoint_and_emits_health(tmp_path):
    rpc = FixtureRPC()
    watcher = WalletWatcher(tmp_path / "wallet.sqlite3", config(recovery=1), rpc, detect)
    watcher.step()
    observations(watcher)
    rpc.blocks[2:] = [block(2, 100, 1), *(block(h, 100) for h in range(3, 6))]
    watcher.step()
    assert history(watcher) == [(watcher.chain, 4, 0, 1)]
    assert [event.type for event in observations(watcher)] == ["wallet_reorg_recovery_blocked"]
    watcher.step()
    assert observations(watcher) == []


def test_outbox_crash_does_not_skip_or_duplicate(tmp_path, monkeypatch):
    rpc = FixtureRPC()
    path = tmp_path / "wallet.sqlite3"
    watcher = WalletWatcher(path, config(batch=1), rpc, detect)
    original = watcher.queue

    def fail_after_write(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("interrupted before cursor commit")

    monkeypatch.setattr(watcher, "queue", fail_after_write)
    with pytest.raises(RuntimeError):
        watcher.step()
    assert history(watcher) == []
    assert observations(watcher) == []
    restarted = WalletWatcher(path, config(batch=1), rpc, detect)
    restarted.step()
    evidence = {}

    def fail_after_evidence(event):
        evidence[event.id] = event
        raise RuntimeError("interrupted after evidence acceptance")

    with pytest.raises(RuntimeError):
        restarted.deliver(fail_after_evidence)
    restarted = WalletWatcher(path, config(batch=1), rpc, detect)
    first = observations(restarted)[0]
    assert evidence[first.id] == first
    assert observations(restarted)[0].id != first.id
    assert observations(restarted) == []


def test_chain_identity_and_policy_separation(tmp_path):
    rpc = FixtureRPC()
    path = tmp_path / "wallet.sqlite3"
    first = WalletWatcher(path, config(batch=1), rpc, detect)
    first.step()
    rpc.identity = 2
    with pytest.raises(Unavailable, match="chain_identity"):
        first.step()
    second = WalletWatcher(path, config(chain_id=2, batch=1), rpc, detect)
    second.step()
    assert len(history(first)) == 2
    assert observations(first)[0].id != observations(second)[0].id
    rpc.identity = 1
    changed = WalletWatcher(path, config(recovery=1), rpc, detect)
    with pytest.raises(Unavailable, match="configuration_changed"):
        changed.step()


def token_log(signature, origin, target, value, asset, index):
    return {"address": asset, "topics": [signature, "0x" + "0" * 24 + origin[2:],
                                          "0x" + "0" * 24 + target[2:]],
            "data": hashed(value), "logIndex": index}


def transaction(rpc, height, index, origin, target, value=0, logs=()):
    tx_hash = hashed(10000 + height * 10 + index)
    rpc.receipts[tx_hash] = {"status": 1, "blockHash": hashed(height), "transactionHash": tx_hash, "logs": logs}
    return {"hash": tx_hash, "from": origin, "to": target, "value": value}


@pytest.mark.parametrize(("signature", "topic"), [
    ("Transfer(address,address,uint256)", TRANSFER),
    ("Approval(address,address,uint256)", APPROVAL),
    ("ApprovalForAll(address,address,bool)", APPROVAL_FOR_ALL),
])
def test_standard_fixture_topics(signature, topic):
    assert Web3.to_hex(event_signature_to_log_topic(signature)) == topic


def test_token_approvals_outflows_and_denylist(monkeypatch):
    rpc = FixtureRPC()
    policy = config(watched={OWNER: {"known_spenders": {LEGITIMATE}, "denylist": {ORDINARY},
                                     "assets": {TOKEN: {"outflow": 100}}}}, nft_assets={NFT})
    detector = WalletDetectors(policy, rpc)
    values = {"decimals": 6, "allowance": 0, "isApprovedForAll": False}
    monkeypatch.setattr(detector, "token_function", lambda asset, fn, *args, height: values[fn])
    specs = [
        (TRANSFER, ORDINARY, 110, TOKEN), (TRANSFER, LEGITIMATE, 99, TOKEN),
        (APPROVAL, LEGITIMATE, 5, TOKEN), (APPROVAL, LEGITIMATE, MAX_ALLOWANCE, TOKEN),
        (APPROVAL, ORDINARY, MAX_ALLOWANCE, TOKEN), (APPROVAL, ORDINARY, MAX_ALLOWANCE, TOKEN),
        (APPROVAL, ORDINARY, 0, TOKEN), (APPROVAL_FOR_ALL, ORDINARY, 1, NFT),
        (APPROVAL_FOR_ALL, ORDINARY, 0, NFT),
    ]
    logs = [token_log(kind, OWNER, to, value, token, index)
            for index, (kind, to, value, token) in enumerate(specs)]
    tx = transaction(rpc, 1, 0, OWNER, TOKEN, logs=logs)
    events = detector("fixture", block(1, transactions=[tx]), {})
    reasons = Counter(item.type for item in events)
    assert reasons == {
        "wallet_user_denylist_interaction": 6, "wallet_large_outflow": 1, "wallet_erc20_approval_limited": 1,
        "wallet_erc20_unlimited_known_spender": 1, "wallet_erc20_unlimited_unknown_spender": 1,
        "wallet_erc20_approval_revoked": 1, "wallet_nft_operator_granted": 1, "wallet_nft_operator_revoked": 1,
    }
    assert len({item.id for item in events}) == len(events)
    outflow = next(item for item in events if item.type == "wallet_large_outflow")
    assert (outflow.details.amount_base_units, outflow.details.token_decimals) == (110, 6)
    unlimited = next(item for item in events if item.type == "wallet_erc20_unlimited_unknown_spender")
    assert unlimited.details.amount_base_units == MAX_ALLOWANCE


def test_drain_and_address_poisoning_grouping():
    rpc = FixtureRPC()
    detector = WalletDetectors(config(watched={OWNER: {"address_book": {LEGITIMATE},
        "assets": {"native": {"outflow": 50, "drain": 60, "dust": 3}}}}), rpc)
    state = {}
    items = [(LOOKALIKE, OWNER, 1), (LEGITIMATE, OWNER, 1), (NEAR_MISS, OWNER, 1), (ORDINARY, OWNER, 1),
             (LOOKALIKE, OWNER, 5), (OWNER, LEGITIMATE, 20), (OWNER, LEGITIMATE, 20)]
    events = []
    for height, (origin, target, value) in enumerate(items, 1):
        tx = transaction(rpc, height, 0, origin, target, value)
        events.extend(detector("fixture", block(height, transactions=[tx]), state))
    assert [event.type for event in events] == ["wallet_suspected_address_poisoning"]
    assert events[0].details.reference_address == LEGITIMATE
    assert state["peers"][OWNER] == [LEGITIMATE]
    for height in (8, 9, 10):
        tx = transaction(rpc, height, 0, OWNER, LEGITIMATE, 20)
        events.extend(detector("fixture", block(height, transactions=[tx]), state))
    assert [event.type for event in events].count("wallet_suspected_drain_pattern") == 1
    empty = block(11) | {"timestamp": 10400}
    assert detector("fixture", empty, state) == []
    assert state["drains"] == {}
