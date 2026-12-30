"""Bounded Web3 reconciliation for the companion recovery registry."""

from urllib.parse import urlsplit

from requests import RequestException, Session
from web3 import Web3
from web3.exceptions import BlockNotFound, ContractLogicError, TransactionNotFound, Web3RPCError
from web3.logs import DISCARD

from cf_v2.hash_provider import ALGORITHM_IDS, Digest
from cf_v2.ledger_client import _digest, digest_ref
from cf_v2.recovery_outbox import HORIZON, ChainUnavailable, ChainView, Receipt, Transaction

RPC_TIMEOUT = 4
RPC_FAILURE = (BlockNotFound, RequestException, Web3RPCError, ContractLogicError, OSError, ValueError)
DIGEST = {"type": "tuple", "components": [{"name": "algoId", "type": "uint8"},
          {"name": "hi", "type": "bytes32"}, {"name": "lo", "type": "bytes32"}]}


def _abi(name, inputs=(), outputs=(), *, action=False):
    return {"type": "function", "name": name, "stateMutability": "nonpayable" if action else "view",
            "inputs": list(inputs), "outputs": list(outputs)}


ID = DIGEST | {"name": "recoveryId"}
EVIDENCE = DIGEST | {"name": "evidence"}
REGISTRY_ABI = [
    _abi("ledger", outputs=({"type": "address"},)),
    _abi("identityAlgoId", outputs=({"type": "uint8"},)),
    _abi("evidenceAlgoId", outputs=({"type": "uint8"},)),
    _abi("isWriter", ({"name": "writer", "type": "address"},), ({"type": "bool"},)),
    _abi("paused", outputs=({"type": "bool"},)),
    _abi("recoveryConfirmation", (ID,), (EVIDENCE,)),
    _abi("confirmRecovery", (ID, EVIDENCE), action=True),
    {"type": "event", "name": "RecoveryConfirmed", "anonymous": False, "inputs": [
        {"name": "recoveryIdHi", "type": "bytes32", "indexed": True},
        {"name": "writer", "type": "address", "indexed": True},
        ID | {"indexed": False}, EVIDENCE | {"indexed": False},
    ]},
]


def _tagged(value):
    return Digest(*value.split(":", 1))


def _hex(value):
    return Web3.to_hex(value)


class RecoveryRegistryTransport:
    def __init__(self, rpc_url, signing_key, *, chain_id, genesis, registry, ledger, deployment_block, algorithm):
        target = urlsplit(rpc_url)
        if (target.scheme != "http" or target.hostname not in {"127.0.0.1", "::1"} or target.port is None
                or target.username or target.password or target.query or target.fragment):
            raise ValueError("Slice 3 registry transport requires an authorized loopback RPC")
        if type(chain_id) is not int or chain_id < 1 or type(deployment_block) is not int or deployment_block < 0:
            raise ValueError("Invalid chain identity or deployment block")
        if len(Web3.to_bytes(hexstr=genesis)) != 32:
            raise ValueError("Invalid genesis hash")
        session = Session()
        session.trust_env = False
        self.web3 = Web3(Web3.HTTPProvider(rpc_url, session=session, exception_retry_configuration=None,
                                           request_kwargs={"timeout": RPC_TIMEOUT, "allow_redirects": False}))
        self._account = self.web3.eth.account.from_key(signing_key)
        self.registry = self.web3.eth.contract(address=Web3.to_checksum_address(registry), abi=REGISTRY_ABI)
        self.binding = {"chain_id": chain_id, "genesis": genesis.lower(), "registry": self.registry.address,
                        "ledger": Web3.to_checksum_address(ledger), "deployment_block": deployment_block,
                        "algorithm": ALGORITHM_IDS[algorithm], "signer": self._account.address}

    def _verify_binding(self, height):
        eth, config, functions = self.web3.eth, self.binding, self.registry.functions
        if (eth.chain_id != config["chain_id"] or _hex(eth.get_block(0)["hash"]) != config["genesis"]
                or height < config["deployment_block"] or not eth.get_code(config["registry"], block_identifier=height)
                or functions.ledger().call(block_identifier=height) != config["ledger"]
                or functions.identityAlgoId().call(block_identifier=height) != config["algorithm"]
                or functions.evidenceAlgoId().call(block_identifier=height) != config["algorithm"]):
            raise ChainUnavailable("Registry or chain binding is unavailable")

    def prepare(self, attempt, evidence, nonce, fee):
        data = self.registry.encode_abi("confirmRecovery", args=[digest_ref(_tagged(attempt)), digest_ref(_tagged(evidence))])
        signed = self._account.sign_transaction({"to": self.registry.address, "data": data, "nonce": nonce,
                                                 "gas": 160_000, "gasPrice": fee, "chainId": self.binding["chain_id"]})
        return Transaction(_hex(signed.hash), bytes(signed.raw_transaction), nonce, fee)

    def publish(self, transaction, attempt):
        try:
            eth, config, functions = self.web3.eth, self.binding, self.registry.functions
            if (eth.chain_id != config["chain_id"] or _hex(eth.get_block(0)["hash"]) != config["genesis"]
                    or not functions.isWriter(config["signer"]).call() or functions.paused().call()):
                raise ChainUnavailable("Submission provider or writer authorization changed")
            if _digest(functions.recoveryConfirmation(digest_ref(_tagged(attempt))).call()) is not None:
                raise ChainUnavailable("Registry identity already exists and requires reconciliation")
            returned = self.web3.eth.send_raw_transaction(transaction.raw)
        except RPC_FAILURE as exc:
            raise ChainUnavailable("RPC submission acknowledgement is unavailable") from exc
        if _hex(returned) != transaction.hash:
            raise ChainUnavailable("Provider returned another signed transaction hash")

    def reconcile(self, attempt, evidence, transactions, prior):
        try:
            return self._reconcile(_tagged(attempt), _tagged(evidence), transactions, prior)
        except RPC_FAILURE as exc:
            raise ChainUnavailable("Cannot reconcile the registry and canonical receipts") from exc

    def _reconcile(self, attempt, evidence, transactions, prior):
        eth = self.web3.eth
        head = eth.get_block("latest")
        height = head["number"]
        self._verify_binding(height)
        account = self._account.address
        latest = eth.get_transaction_count(account, height)
        pending = eth.get_transaction_count(account, "pending")
        functions = self.registry.functions
        authorized = (functions.isWriter(account).call(block_identifier=height)
                      and not functions.paused().call(block_identifier=height))
        fee = eth.gas_price
        actual = _digest(functions.recoveryConfirmation(digest_ref(attempt)).call(block_identifier=height))
        prior_canonical = None
        if prior is not None:
            prior_canonical = prior.block <= height and _hex(eth.get_block(prior.block)["hash"]) == prior.block_hash
        state, receipt, pending_hash = self._transactions(attempt, evidence, actual, height, transactions, prior, prior_canonical)
        if state == "clear" and transactions and latest > transactions[-1].nonce:
            state = "nonce_conflict"
        if eth.get_block(height)["hash"] != head["hash"]:
            raise ChainUnavailable("Canonical head changed during recovery reconciliation")
        return ChainView(state, height, latest, pending, authorized, fee, receipt, pending_hash, prior_canonical)

    def _transactions(self, attempt, expected, actual, height, transactions, prior, prior_canonical):
        if actual is not None and actual != expected:
            return "conflict", None, None
        eth = self.web3.eth
        hashes = {transaction.hash for transaction in transactions}
        if prior is not None and prior_canonical:
            hashes.add(prior.tx)
        if actual is not None:
            events = self.registry.events.RecoveryConfirmed().get_logs(
                from_block=max(self.binding["deployment_block"], height - HORIZON), to_block=height,
                argument_filters={"recoveryIdHi": attempt.to_bytes()[:32]})
            hashes.update(_hex(event["transactionHash"]) for event in events if _digest(event["args"]["recoveryId"]) == attempt)
        revert, pending = None, None
        for tx in sorted(hashes):
            try:
                raw = eth.get_transaction_receipt(tx)
            except TransactionNotFound:
                raw = None
            if raw is None:
                try:
                    record = eth.get_transaction(tx)
                except TransactionNotFound:
                    continue
                if record["blockNumber"] is None:
                    if tx not in {item.hash for item in transactions} or pending is not None:
                        return "conflict", None, None
                    pending = tx
                continue
            block = raw["blockNumber"]
            if block > height or eth.get_block(block)["hash"] != raw["blockHash"]:
                continue
            if raw["to"] != self.registry.address or _hex(raw["transactionHash"]) != tx:
                return "conflict", None, None
            checked = Receipt(tx, block, _hex(raw["blockHash"]), None)
            if raw["status"] == 0:
                revert = checked
                continue
            events = self.registry.events.RecoveryConfirmed().process_receipt(raw, errors=DISCARD)
            matches = [event for event in events if event["address"] == self.registry.address
                       and _digest(event["args"]["recoveryId"]) == attempt and _digest(event["args"]["evidence"]) == expected
                       and event["args"]["writer"] == raw["from"]]
            if len(matches) == 1 and actual == expected:
                return "included", Receipt(tx, block, checked.block_hash, matches[0]["logIndex"]), None
            return "conflict", None, None
        if actual is not None:
            return "conflict", None, None
        if revert is not None:
            return "reverted", revert, None
        return ("pending" if pending else "clear"), None, pending
