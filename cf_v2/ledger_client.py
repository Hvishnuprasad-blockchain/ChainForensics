"""Web3 transport and independent, confirmation-pinned ledger reads."""

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from requests import RequestException
from web3 import Web3
from web3.exceptions import ContractLogicError, TransactionNotFound, Web3RPCError
from web3.logs import DISCARD

from cf_v2.anchor_queue import AnchorOperation, PermanentAnchorError, RetryableAnchorError, SignedAnchor
from cf_v2.flags import HashAlgorithm
from cf_v2.hash_chain import ChainHead
from cf_v2.hash_provider import ALGORITHM_IDS, Digest, HashProvider

_ALGORITHMS = {identifier: algorithm for algorithm, identifier in ALGORITHM_IDS.items()}
_ZERO = bytes(32)
_RPC_ERRORS = (RequestException, Web3RPCError, OSError)


def digest_ref(digest: Digest | None) -> tuple[int, bytes, bytes]:
    if digest is None:
        return 0, _ZERO, _ZERO
    raw = digest.to_bytes()
    return ALGORITHM_IDS[digest.algorithm], raw[:32], raw[32:] or _ZERO


def _digest(value) -> Digest | None:
    if isinstance(value, Mapping):
        number, hi, lo = value["algoId"], value["hi"], value["lo"]
    else:
        number, hi, lo = value
    if len(hi) != 32 or len(lo) != 32:
        raise ValueError("Invalid digest words from ledger")
    if number == 0 and hi == lo == _ZERO:
        return None
    if number not in _ALGORITHMS or (number != 1 and lo != _ZERO):
        raise ValueError("Invalid digest layout from ledger")
    return Digest(_ALGORITHMS[number], (hi + lo if number == 1 else hi).hex())


@dataclass(frozen=True, slots=True)
class EventAnchor:
    position: int
    digest: Digest
    previous: Digest | None


@dataclass(frozen=True, slots=True)
class BatchAnchor:
    number: int
    first_event: int
    last_event: int
    leaf_count: int
    root: Digest
    previous: Digest | None


@dataclass(frozen=True, slots=True)
class LedgerSnapshot:
    head: ChainHead
    batch_head: tuple[Digest | None, int, int]
    events: tuple[EventAnchor, ...]
    batches: tuple[BatchAnchor, ...]


def _event(args) -> EventAnchor:
    digest = _digest(args["digest"])
    if digest is None:
        raise ValueError("Event anchor digest is missing")
    return EventAnchor(args["position"], digest, _digest(args["previous"]))


def _batch(args) -> BatchAnchor:
    root = _digest(args["root"])
    if root is None:
        raise ValueError("Batch anchor root is missing")
    return BatchAnchor(
        args["batchNumber"], args["firstEvent"], args["lastEvent"], args["leafCount"],
        root, _digest(args["previous"]),
    )


class LedgerReader:
    def __init__(
        self, web3: Web3, address: str, artifact: str | Path, *, chain_id: int, deployment_block: int,
        event_algorithm: HashAlgorithm = HashAlgorithm.SHA512,
        batch_algorithm: HashAlgorithm = HashAlgorithm.SHA512,
        confirmations: int = 1,
    ) -> None:
        if (
            type(chain_id) is not int or chain_id < 1
            or type(deployment_block) is not int or deployment_block < 0
            or type(confirmations) is not int or confirmations < 1
        ):
            raise ValueError("Invalid ledger network or confirmation policy")
        self.web3 = web3
        self.chain_id = chain_id
        self.confirmations = confirmations
        self.deployment_block = deployment_block
        self.contract = web3.eth.contract(
            address=Web3.to_checksum_address(address), abi=json.loads(Path(artifact).read_text(encoding="utf-8"))["abi"],
        )
        self._check_network()
        if (
            self.contract.functions.eventAlgoId().call() != ALGORITHM_IDS[event_algorithm]
            or self.contract.functions.batchAlgoId().call() != ALGORITHM_IDS[batch_algorithm]
        ):
            raise ValueError("Ledger differs from the configured algorithm policy")

    def _check_network(self) -> None:
        if self.web3.eth.chain_id != self.chain_id:
            raise ValueError("RPC chain differs from the configured ledger network")

    def snapshot(self) -> LedgerSnapshot:
        try:
            self._check_network()
            latest = self.web3.eth.block_number
            height = latest - (self.confirmations - 1)
            if height < self.deployment_block:
                raise RetryableAnchorError("Ledger is awaiting the required confirmations")
            block_hash = self.web3.eth.get_block(height)["hash"]
            contract = self.contract
            digest, position = contract.functions.eventHead().call(block_identifier=height)
            root, number, last = contract.functions.batchHead().call(block_identifier=height)
            events = []
            batches = []
            for start in range(self.deployment_block, height + 1, 2000):
                end = min(height, start + 1999)
                events.extend(_event(log["args"]) for log in contract.events.EventAnchored().get_logs(
                    from_block=start, to_block=end,
                ))
                batches.extend(_batch(log["args"]) for log in contract.events.BatchRootAnchored().get_logs(
                    from_block=start, to_block=end,
                ))
            if self.web3.eth.get_block(height)["hash"] != block_hash:
                raise RetryableAnchorError("Confirmed ledger view changed during the read")
            return LedgerSnapshot(ChainHead(position, _digest(digest)), (_digest(root), number, last),
                                  tuple(events), tuple(batches))
        except _RPC_ERRORS as exc:
            raise RetryableAnchorError("Confirmed ledger view is unavailable") from exc


class Web3AnchorTransport:
    def __init__(self, reader: LedgerReader, signing_key: str | bytes) -> None:
        self._reader = reader
        self._account = reader.web3.eth.account.from_key(signing_key)
        self.identity = f"{reader.chain_id}:{reader.contract.address}:{self._account.address}"

    def pending_nonce(self) -> int:
        try:
            self._reader._check_network()
            return self._reader.web3.eth.get_transaction_count(self._account.address, "pending")
        except _RPC_ERRORS as exc:
            raise RetryableAnchorError("Pending nonce is unavailable") from exc

    def prepare(self, operation: AnchorOperation, nonce: int) -> SignedAnchor:
        ledger = self._reader.contract.functions
        algorithm, hi, lo = digest_ref(operation.digest)
        previous = digest_ref(operation.previous)
        if operation.kind == "event":
            function = ledger.anchorEvent(hi, lo, previous, algorithm)
        else:
            function = ledger.anchorBatchRoot(hi, lo, operation.leaf_count, algorithm, previous)
        origin = {"from": self._account.address}
        try:
            gas = function.estimate_gas(origin)
            transaction = function.build_transaction(
                origin | {"gas": gas, "nonce": nonce, "chainId": self._reader.chain_id}
            )
        except ContractLogicError as exc:
            raise PermanentAnchorError("Contract rejected anchor before signing") from exc
        except _RPC_ERRORS as exc:
            raise RetryableAnchorError("Transaction preparation is unavailable") from exc
        signed = self._account.sign_transaction(transaction)
        return SignedAnchor(bytes(signed.raw_transaction), bytes(signed.hash))

    def publish(self, transaction: SignedAnchor) -> None:
        try:
            returned = self._reader.web3.eth.send_raw_transaction(transaction.raw)
        except ContractLogicError as exc:
            raise PermanentAnchorError("Contract rejected the submitted anchor") from exc
        except _RPC_ERRORS as exc:
            # A relay may have accepted the bytes before the connection failed.
            # Pending retries poll the original hash and never sign a replacement.
            if isinstance(exc, Web3RPCError) and any(
                text in str(exc).lower() for text in ("already known", "nonce too low")
            ):
                return
            raise RetryableAnchorError("Anchor submission or acknowledgement is unavailable") from exc
        if bytes(returned) != transaction.transaction_hash:
            raise RetryableAnchorError("RPC acknowledgement does not match the signed transaction")

    def outcome(self, transaction: SignedAnchor, operation: AnchorOperation) -> bool | None:
        web3 = self._reader.web3
        try:
            receipt = web3.eth.get_transaction_receipt(transaction.transaction_hash)
            height = receipt["blockNumber"]
            if web3.eth.block_number - height + 1 < self._reader.confirmations:
                return None
            if receipt["blockHash"] != web3.eth.get_block(height)["hash"]:
                return None
        except TransactionNotFound:
            return None
        except _RPC_ERRORS as exc:
            raise RetryableAnchorError("Anchor receipt is unavailable") from exc
        if receipt["status"] != 1 or receipt["to"] != self._reader.contract.address:
            return False
        ledger = self._reader.contract.events
        if operation.kind == "event":
            logs = ledger.EventAnchored().process_receipt(receipt, errors=DISCARD)
            if len(logs) != 1 or logs[0]["address"] != self._reader.contract.address:
                return False
            anchor = _event(logs[0]["args"])
            return (anchor.digest, anchor.previous) == (operation.digest, operation.previous)
        logs = ledger.BatchRootAnchored().process_receipt(receipt, errors=DISCARD)
        if len(logs) != 1 or logs[0]["address"] != self._reader.contract.address:
            return False
        anchor = _batch(logs[0]["args"])
        return (anchor.root, anchor.previous, anchor.leaf_count) == (
            operation.digest, operation.previous, operation.leaf_count,
        )


def reader_from_environment(provider: HashProvider) -> tuple[LedgerReader | None, HashProvider]:
    """Load the optional public trust source without accepting network details from request bodies."""
    prefix = "CF_V2_LEDGER_"
    configured = {key.removeprefix(prefix): value for key, value in os.environ.items() if key.startswith(prefix)}
    batch_provider = HashProvider(configured.get("BATCH_ALGORITHM", provider.algorithm))
    if not configured:
        return None, batch_provider
    required = {"RPC_URL", "ADDRESS", "ARTIFACT", "CHAIN_ID", "DEPLOYMENT_BLOCK"}
    if not required <= configured.keys():
        raise ValueError("Incomplete V2 ledger configuration")
    reader = LedgerReader(
        Web3(Web3.HTTPProvider(configured["RPC_URL"], request_kwargs={"timeout": 5})),
        configured["ADDRESS"], configured["ARTIFACT"],
        chain_id=int(configured["CHAIN_ID"]), deployment_block=int(configured["DEPLOYMENT_BLOCK"]),
        event_algorithm=provider.algorithm, batch_algorithm=batch_provider.algorithm,
        confirmations=int(configured.get("CONFIRMATIONS", "1")),
    )
    return reader, batch_provider
