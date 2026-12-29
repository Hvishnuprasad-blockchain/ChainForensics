"""Read-only detection policies for approved ledgers and registered watch addresses."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from hexbytes import HexBytes
from web3 import Web3
from web3.exceptions import BadFunctionCallOutput, ContractLogicError, MismatchedABI
from web3.logs import DISCARD

from cf_v2.ledger_client import _digest
from cf_v2.reconcile import compare_confirmed_head
from cf_v2.wallet_watcher import NATIVE, Unavailable, event_for, hex_value

TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
# ABI selectors and log topics belong to the EVM wire protocol.
APPROVAL_FOR_ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"
MAX_ALLOWANCE = 2**256 - 1
MUTATORS = {"setWriter": "admin", "unpause": "admin", "pause": "guardian",
            "anchorEvent": "writer", "anchorBatchRoot": "writer"}
TOKEN_ABI = [
    {"type": "function", "name": name, "stateMutability": "view",
     "inputs": [{"name": label, "type": "address"} for label in labels],
     "outputs": [{"name": "", "type": output}]}
    for name, output, labels in (("balanceOf", "uint256", ("owner",)),
                                  ("allowance", "uint256", ("owner", "spender")),
                                  ("decimals", "uint8", ()),
                                  ("isApprovedForAll", "bool", ("owner", "operator")))
]


def checksum(address):
    return Web3.to_checksum_address(address)


def address_topic(topic):
    raw = HexBytes(topic)
    if len(raw) != 32 or any(raw[:12]):
        return None
    return hex_value(raw[-20:])


def log_fields(log):
    if len(log["topics"]) != 3 or len(HexBytes(log["data"])) != 32:
        return None
    signature, sender, recipient = log["topics"]
    origin, destination = address_topic(sender), address_topic(recipient)
    if origin is None or destination is None:
        return None
    return hex_value(signature), origin, destination, int.from_bytes(HexBytes(log["data"]))


class WalletDetectors:
    def __init__(self, config, rpc, *, evidence_path=None, provider=None, ledger_address=None,
                 anchor_signer=None, artifact=None):
        self.config, self.rpc = config, rpc
        self.evidence_path = Path(evidence_path).resolve().as_uri() + "?mode=ro" if evidence_path else None
        self.provider = provider
        self.ledger_address = ledger_address.lower() if ledger_address else None
        self.anchor_signer = anchor_signer
        self.contracts = {}
        if config.contracts:
            abi = json.loads(Path(artifact).read_text(encoding="utf-8"))["abi"]
            self.contracts = {address: rpc.web3.eth.contract(address=checksum(address), abi=abi)
                              for address in config.contracts}

    def __call__(self, chain, block, state):
        events = []
        height = block["number"]

        def emit(entity, reason, severity, **data):
            events.append(event_for(chain, block, entity, reason, severity, **data))

        balances = dict(observed=0, authorized=0)
        writers = {}
        allowances = {}
        operators = {}
        for tx in block["transactions"]:
            tx_hash = hex_value(tx["hash"])
            receipt = self.rpc.receipt(tx_hash)
            if (hex_value(receipt["blockHash"]) != hex_value(block["hash"]) or
                    hex_value(receipt["transactionHash"]) != tx_hash or receipt["status"] not in (0, 1)):
                raise Unavailable("wallet_receipt_view_changed")
            origin = tx["from"].lower()
            target = tx["to"].lower() if tx["to"] else None
            success = receipt["status"] == 1
            own_ledger_call = origin == self.anchor_signer and target == self.ledger_address
            expected = (own_ledger_call or origin == self.config.operator) and self.expected(
                origin, tx["nonce"], tx_hash
            )
            self.contract_call(tx, origin, target, success, height, writers, emit)
            self.operator_tx(tx, tx_hash, receipt, origin, target, expected, balances, emit)
            if not (own_ledger_call and expected):
                self.deny(origin, target, emit, tx_hash, None, None)
            if not success:
                continue
            if tx["value"]:
                self.transfer(block, state, origin, target, NATIVE, tx["value"], origin, tx_hash, None, emit)
            self.logs(block, state, origin, tx_hash, receipt, writers, allowances, operators, emit)
        if self.config.operator:
            self.operator_balance(height, state, balances, emit)
        if self.ledger_address in self.contracts:
            self.head(height, state, emit)
        self.expire_drain(block["timestamp"], state)
        return events

    def contract_call(self, tx, origin, target, success, height, writers, emit):
        contract = self.contracts.get(target)
        if contract is None or height < self.config.contracts[target].deployment:
            return
        try:
            fn = contract.get_function_by_selector(HexBytes(tx["input"])[:4])
        except (ValueError, MismatchedABI):
            return
        role = MUTATORS.get(fn.fn_name)
        if role is None:
            return
        if role == "writer" and (target, origin) in writers:
            authorized = writers[target, origin]
        elif role == "writer" and height == self.config.contracts[target].deployment:
            authorized = False
        else:
            function = contract.functions.isWriter(checksum(origin)) if role == "writer" else getattr(
                contract.functions, role)()
            value = self.rpc.call(function.call, block_identifier=height - 1 if role == "writer" else height)
            authorized = value if role == "writer" else value.lower() == origin
        if not authorized:
            reason = "wallet_unauthorized_contract_success" if success else "wallet_unauthorized_contract_rejected"
            emit(target, reason, "critical" if success else "medium", tx=hex_value(tx["hash"]),
                 counterparty=origin, wallet_context=fn.fn_name)

    def logs(self, block, state, origin, tx_hash, receipt, writers, allowances, operators, emit):
        # Receipt-local positions remain stable when a transaction moves within a block.
        positions = {entry["logIndex"]: index for index, entry in enumerate(receipt["logs"])}
        if self.contracts:
            for contract_address in {entry["address"].lower() for entry in receipt["logs"]} & self.contracts.keys():
                contract = self.contracts[contract_address]
                policy = self.config.contracts[contract_address]
                if block["number"] < policy.deployment:
                    continue
                for entry in contract.events.WriterStatusChanged().process_receipt(receipt, errors=DISCARD):
                    if entry["address"].lower() != contract_address:
                        continue
                    writer = entry["args"]["writer"].lower()
                    enabled = entry["args"]["enabled"]
                    writers[contract_address, writer] = enabled
                    authority = ("unreviewed" if policy.writer_changes is None else
                                 "approved" if tx_hash in policy.writer_changes else "unrecorded")
                    emit(contract_address, "wallet_writer_granted" if enabled else "wallet_writer_revoked",
                         "medium" if authority == "unrecorded" else "info", tx=tx_hash,
                         position=positions[entry["logIndex"]], counterparty=writer, wallet_context=authority)
        for index, entry in enumerate(receipt["logs"]):
            fields = log_fields(entry)
            if fields is None:
                continue
            signature, sender, recipient, value = fields
            asset = entry["address"].lower()
            policy = self.config.watched.get(sender)
            destination = self.config.watched.get(recipient)
            if signature == TRANSFER and ((policy and asset in policy.assets) or
                                          (destination and asset in destination.assets)):
                self.deny(sender, recipient, emit, tx_hash, index, asset)
                self.transfer(block, state, sender, recipient, asset, value, origin, tx_hash, index, emit)
            if policy is None:
                continue
            if signature == APPROVAL and asset in policy.assets:
                self.deny(sender, recipient, emit, tx_hash, index, asset, interaction="approval")
                self.approval(block["number"], policy, sender, recipient, asset, value, allowances,
                              tx_hash, index, emit)
            if signature == APPROVAL_FOR_ALL and asset in self.config.nft_assets and value in (0, 1):
                self.deny(sender, recipient, emit, tx_hash, index, asset, interaction="operator_approval")
                key = asset, sender, recipient
                previous = operators.get(key)
                if key not in operators and value and self.config.nft_grants:
                    previous = self.token_function(asset, "isApprovedForAll", sender, recipient,
                                                   height=block["number"] - 1)
                operators[key] = bool(value)
                if value == 0 or (self.config.nft_grants and previous is not True):
                    reason = ("wallet_nft_operator_revoked" if not value else "wallet_nft_operator_granted"
                              if previous is False else "wallet_nft_operator_prior_unknown")
                    emit(sender, reason, "high" if value else "info", tx=tx_hash, position=index,
                         asset=asset, counterparty=recipient)

    def expected(self, sender, nonce, tx_hash):
        if self.evidence_path is None:
            raise Unavailable("wallet_authorization_store_unavailable")
        with closing(sqlite3.connect(self.evidence_path, uri=True)) as db:
            writer = db.execute("SELECT identity FROM v2_anchor_writer WHERE singleton=1").fetchone()
            if writer is None or self.ledger_address is None or writer[0].lower() != (
                f"{self.config.chain_id}:{self.ledger_address}:{sender}"
            ):
                raise Unavailable("wallet_authorization_scope_mismatch")
            return db.execute("""SELECT state FROM v2_anchor_queue WHERE nonce=? AND transaction_hash=?
                                 AND state IN ('pending','confirmed','failed')""",
                              (nonce, HexBytes(tx_hash))).fetchone() is not None

    def operator_tx(self, tx, tx_hash, receipt, origin, target, expected, balances, emit):
        operator = self.config.operator
        if not operator:
            return
        value = tx["value"] if receipt["status"] else 0
        incoming = value if target == operator and origin != operator else 0
        balances["observed"] += incoming
        balances["authorized"] += incoming
        if origin == operator:
            cost = (value if target != operator else 0) + receipt["gasUsed"] * receipt["effectiveGasPrice"]
            cost += receipt.get("blobGasUsed", 0) * receipt.get("blobGasPrice", 0)
            balances["observed"] -= cost
            if expected:
                balances["authorized"] -= cost
            else:
                emit(operator, "wallet_unexpected_operator_tx_possible_key_compromise", "critical",
                     tx=tx_hash, nonce=tx["nonce"], counterparty=target)

    def operator_balance(self, height, state, balances, emit):
        operator = self.config.operator
        old = state.get("operator_balance")
        if old is None:
            old = self.rpc.call(self.rpc.web3.eth.get_balance, checksum(operator), height - 1)
        current = self.rpc.call(self.rpc.web3.eth.get_balance, checksum(operator), height)
        unexplained = max(old + balances["authorized"] - current, balances["observed"] - balances["authorized"])
        if self.config.balance_drop is not None and unexplained >= self.config.balance_drop:
            emit(operator, "wallet_unexpected_balance_drop", "high", asset=NATIVE, amount_base_units=unexplained)
        low = self.config.low_gas is not None and current < self.config.low_gas
        if low != state.get("operator_low", False):
            emit(operator, "wallet_low_gas_balance" if low else "wallet_gas_balance_recovered",
                 "medium" if low else "info", asset=NATIVE, amount_base_units=current)
        state["operator_balance"] = current
        state["operator_low"] = low

    def head(self, height, state, emit):
        address = self.ledger_address
        if height < self.config.contracts[address].deployment:
            return
        functions = self.contracts[address].functions
        digest, position = self.rpc.call(functions.eventHead().call, block_identifier=height)
        algorithm = self.rpc.call(functions.eventAlgoId().call, block_identifier=height)
        if self.evidence_path is None:
            raise Unavailable("wallet_evidence_head_unavailable")
        try:
            mismatch = compare_confirmed_head(self.evidence_path, self.provider, algorithm, position, _digest(digest))
        except ValueError:
            mismatch = "invalid_head_digest"
        count = state.get("head_divergence", 0) + 1 if mismatch else 0
        if count == self.config.reconcile_blocks:
            emit(address, "wallet_confirmed_head_mismatch", "high", wallet_context=mismatch)
        state["head_divergence"] = count

    def deny(self, origin, target, emit, tx_hash, index, asset, interaction="transfer"):
        for owner, other, direction in ((origin, target, "outgoing"), (target, origin, "incoming")):
            policy = self.config.watched.get(owner)
            if policy and other in policy.denylist:
                emit(owner, "wallet_user_denylist_interaction", "high", tx=tx_hash, position=index,
                     asset=asset, counterparty=other, wallet_context=f"{direction}_{interaction}", identity=direction)

    def token_function(self, asset, function, *args, height):
        contract = self.rpc.web3.eth.contract(address=checksum(asset), abi=TOKEN_ABI)
        try:
            return self.rpc.call(getattr(contract.functions, function)(*map(checksum, args)).call,
                                 block_identifier=height)
        except (BadFunctionCallOutput, ContractLogicError):
            return None

    def approval(self, height, policy, owner, spender, asset, value, allowances, tx_hash, index, emit):
        key = asset, owner, spender
        previous = allowances.get(key)
        if key not in allowances and value == MAX_ALLOWANCE:
            previous = self.token_function(asset, "allowance", owner, spender, height=height - 1)
        allowances[key] = value
        known = spender in policy.known_spenders
        if value == 0:
            reason = "wallet_erc20_approval_revoked"
        elif value != MAX_ALLOWANCE:
            reason = "wallet_erc20_approval_limited"
        elif previous == MAX_ALLOWANCE:
            return
        elif previous is None:
            reason = "wallet_erc20_unlimited_prior_unknown"
        else:
            reason = "wallet_erc20_unlimited_known_spender" if known else "wallet_erc20_unlimited_unknown_spender"
        emit(owner, reason, "high" if value == MAX_ALLOWANCE and not known else "info", tx=tx_hash,
             position=index, counterparty=spender, asset=asset, amount_base_units=value,
             wallet_context="known_spender" if known else "unknown_spender")

    def transfer(self, block, state, owner, recipient, asset, value, origin, tx_hash, index, emit):
        policy = self.config.watched.get(owner)
        if value == 0 or owner == recipient:
            return
        if policy and asset in policy.assets:
            thresholds = policy.assets[asset]
            if thresholds.outflow is not None and value >= thresholds.outflow:
                decimals = 18 if asset == NATIVE else self.token_function(asset, "decimals", height=block["number"])
                emit(owner, "wallet_large_outflow", "medium", counterparty=recipient, asset=asset,
                     amount_base_units=value, token_decimals=decimals, tx=tx_hash, position=index)
            if thresholds.drain is not None:
                self.drain(block, state, owner, recipient, asset, value, thresholds.drain, tx_hash, index, emit)
        self.poisoning(state, owner, recipient, origin, asset, value, tx_hash, index, emit)
        if policy and origin == owner and recipient and recipient != "0x" + "0" * 40 and recipient not in policy.denylist:
            peers = state.setdefault("peers", {}).setdefault(owner, [])
            references = policy.address_book.union(peers)
            if recipient not in references and self.lookalike(recipient, references):
                return
            if recipient in peers:
                peers.remove(recipient)
            peers.append(recipient)
            del peers[:max(0, len(peers) - self.config.recent_count)]

    def poisoning(self, state, source, recipient, initiator, asset, value, tx_hash, index, emit):
        policy = self.config.watched.get(recipient)
        if policy is None or asset not in policy.assets or initiator == recipient:
            return
        dust = policy.assets[asset].dust
        if dust is None or value > dust or source == "0x" + "0" * 40:
            return
        recent = state.get("peers", {}).get(recipient, [])
        references = policy.address_book.union(recent)
        if source in references:
            return
        match = self.lookalike(source, references)
        if match:
            emit(recipient, "wallet_suspected_address_poisoning", "medium", counterparty=source,
                 reference_address=match, wallet_context=f"matching_{self.config.prefix}_prefix_{self.config.suffix}_suffix",
                 asset=asset, amount_base_units=value, tx=tx_hash, position=index)

    def lookalike(self, source, references):
        prefix, suffix = self.config.prefix, self.config.suffix
        return next((ref for ref in sorted(references) if source != ref
                     and source[2:2 + prefix] == ref[2:2 + prefix] and source[-suffix:] == ref[-suffix:]), None)

    def expire_drain(self, stamp, state):
        drains = state.setdefault("drains", {})
        for key, group in list(drains.items()):
            group["buckets"] = [row for row in group["buckets"] if stamp - row[0] <= self.config.drain_seconds]
            if not group["buckets"]:
                del drains[key]

    def drain(self, block, state, owner, recipient, asset, value, threshold, tx_hash, index, emit):
        stamp = block["timestamp"]
        self.expire_drain(stamp, state)
        group = state["drains"].setdefault(f"{owner}:{asset}", {"buckets": [], "active": False})
        buckets = group["buckets"]
        if buckets and buckets[-1][0] == stamp:
            buckets[-1][2] += 1
            buckets[-1][3] += value
        else:
            buckets.append([stamp, block["number"], 1, value])
        total = sum(row[3] for row in buckets)
        if group["active"] or total < threshold or sum(row[2] for row in buckets) < self.config.drain_count:
            return
        if self.config.drain_balance_bps:
            first = buckets[0][1] - 1
            last = block["number"]
            if asset == NATIVE:
                balance = self.rpc.web3.eth.get_balance
                before = self.rpc.call(balance, checksum(owner), first)
                after = self.rpc.call(balance, checksum(owner), last)
            else:
                before = self.token_function(asset, "balanceOf", owner, height=first)
                after = self.token_function(asset, "balanceOf", owner, height=last)
            if before and after is not None and (before - after) * 10000 < before * self.config.drain_balance_bps:
                return
        group["active"] = True
        emit(owner, "wallet_suspected_drain_pattern", "high", counterparty=recipient, asset=asset,
             amount_base_units=total, tx=tx_hash, position=index)
