"""Confirmation-pinned wallet observations and durable evidence handoff."""

import asyncio
import json
import logging
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from time import monotonic, sleep
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints, model_validator
from requests import RequestException
from web3 import Web3
from web3.exceptions import BlockNotFound, TransactionNotFound, Web3RPCError

from cf_v2.hash_provider import HashProvider
from cf_v2.security_event import EventEntity, RedactedDetails, SecurityEvent

LOG = logging.getLogger(__name__)
HEX_ADDRESS = Annotated[str, StringConstraints(pattern=r"^0x[0-9a-f]{40}$")]
HEX_HASH = Annotated[str, StringConstraints(pattern=r"^0x[0-9a-f]{64}$")]
Address = Annotated[HEX_ADDRESS, BeforeValidator(lambda value: value.lower() if isinstance(value, str) else value)]
Hash = Annotated[HEX_HASH, BeforeValidator(lambda value: value.lower() if isinstance(value, str) else value)]
Amount = Annotated[int, Field(ge=0, lt=2**256)]
NATIVE = "native"


class ConfigModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


class Asset(ConfigModel):
    outflow: Amount | None = None
    dust: Amount | None = None
    drain: Amount | None = None

    @model_validator(mode="after")
    def nonzero_thresholds(self):
        if self.outflow == 0 or self.drain == 0:
            raise ValueError("Outflow and drain thresholds must be positive")
        return self


class WatchAddress(ConfigModel):
    known_spenders: set[Address] = Field(default_factory=set, max_length=4096)
    denylist: set[Address] = Field(default_factory=set, max_length=4096)
    address_book: set[Address] = Field(default_factory=set, max_length=4096)
    assets: dict[Address | str, Asset] = Field(default_factory=dict, max_length=128)

    @model_validator(mode="after")
    def normalize_assets(self):
        normalized = {key.lower(): value for key, value in self.assets.items()}
        if len(normalized) != len(self.assets) or any(
            key != NATIVE and (not Web3.is_address(key) or len(key) != 42 or not key.startswith("0x"))
            for key in normalized
        ):
            raise ValueError("Assets must be distinct native or ERC-20 addresses")
        self.assets = normalized
        return self


class Ledger(ConfigModel):
    deployment: Annotated[int, Field(ge=0)]
    writer_changes: set[Hash] | None = Field(default=None, max_length=4096)


class WatchConfig(ConfigModel):
    chain_id: Annotated[int, Field(gt=0, lt=2**63)]
    genesis: Hash
    start: Annotated[int, Field(ge=1)] = 1
    confirmations: Annotated[int, Field(ge=1, le=1024)] = 3
    poll_seconds: Annotated[float, Field(gt=0, le=300)] = 2
    timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 4
    retries: Annotated[int, Field(ge=0, le=6)] = 2
    backoff_seconds: Annotated[float, Field(gt=0, le=5)] = 0.25
    batch: Annotated[int, Field(ge=1, le=128)] = 8
    recovery: Annotated[int, Field(ge=1, le=1024)] = 32
    contracts: dict[Address, Ledger] = Field(default_factory=dict, max_length=16)
    operator: Address | None = None
    low_gas: Amount | None = None
    balance_drop: Amount | None = None
    reconcile_blocks: Annotated[int, Field(ge=1, le=1024)] = 3
    watched: dict[Address, WatchAddress] = Field(default_factory=dict, max_length=256)
    drain_seconds: Annotated[int, Field(ge=1, le=86400)] = 300
    drain_count: Annotated[int, Field(ge=2, le=256)] = 3
    drain_balance_bps: Annotated[int, Field(ge=0, le=10000)] = 0
    recent_count: Annotated[int, Field(ge=0, le=256)] = 16
    prefix: Annotated[int, Field(ge=2, le=20)] = 4
    suffix: Annotated[int, Field(ge=2, le=20)] = 4
    nft_grants: bool = True
    nft_assets: set[Address] = Field(default_factory=set, max_length=128)

    @model_validator(mode="after")
    def scope_required(self):
        if not (self.contracts or self.operator or self.watched):
            raise ValueError("Configure an explicit monitored entity")
        if self.balance_drop == 0:
            raise ValueError("Balance-drop threshold must be positive")
        if self.prefix + self.suffix >= 40:
            raise ValueError("Similarity thresholds must leave room for a different address")
        return self


class Unavailable(RuntimeError):
    pass


def hex_value(value):
    return Web3.to_hex(value) if not isinstance(value, str) else value.lower()


def event_for(chain, block, entity, reason, severity, *, tx=None, position=None, identity=None, **details):
    key = ["wallet", chain, tx or hex_value(block["hash"]), position, entity, reason, identity]
    digest, _ = HashProvider().evidence(key)
    return SecurityEvent(
        id="wallet-" + digest.hex, ts=datetime.fromtimestamp(block["timestamp"], timezone.utc),
        layer="wallet", entity=EventEntity(kind="address" if entity.startswith("0x") else "client_id", value=entity),
        type=reason, severity=severity, stage="none", confidence=1.0,
        details=RedactedDetails(chain_ref=chain, block_number=block["number"], block_hash=hex_value(block["hash"]),
                                tx_hash=tx, event_position=position, **details),
        incident_ref=None,
    )


class RPC:
    def __init__(self, url, config):
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.fragment:
            raise ValueError("Wallet RPC requires an HTTP or HTTPS URL")
        self.web3 = Web3(Web3.HTTPProvider(
            url, request_kwargs={"timeout": config.timeout_seconds}, exception_retry_configuration=None,
        ))
        self.config = config

    def call(self, operation, *args, **kwargs):
        for attempt in range(self.config.retries + 1):
            try:
                return operation(*args, **kwargs)
            except (Web3RPCError, BlockNotFound, TransactionNotFound, RequestException, OSError):
                if attempt == self.config.retries:
                    raise Unavailable("wallet_rpc_unavailable") from None
                sleep(min(self.config.backoff_seconds * 2**attempt, 10))

    def block(self, number, full=False):
        return self.call(self.web3.eth.get_block, number, full_transactions=full)

    def height(self):
        return self.call(lambda: self.web3.eth.block_number)

    def chain_id(self):
        return self.call(lambda: self.web3.eth.chain_id)

    def receipt(self, tx):
        return self.call(self.web3.eth.get_transaction_receipt, tx)


class WalletWatcher:
    """Single logical consumer per configured chain and policy."""

    def __init__(self, path, config, rpc, detect):
        self.path, self.config, self.rpc, self.detect = path, config, rpc, detect
        self.chain = f"{config.chain_id}:{config.genesis}"
        digest, _ = HashProvider().evidence(config.model_dump(mode="json", exclude={
            "batch", "poll_seconds", "timeout_seconds", "retries", "backoff_seconds",
        }, round_trip=True) | self._sorted_sets(config))
        self.policy = digest.hex
        self.health = "starting"
        self.lag = None
        self.checkpoint = 0
        self.delivered = 0
        self.delivery_backlog = None
        self.delivery_error = False
        with self.write() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS wallet_cursor (
                chain TEXT PRIMARY KEY, policy TEXT NOT NULL, height INTEGER NOT NULL,
                epoch INTEGER NOT NULL, blocked INTEGER NOT NULL DEFAULT 0)""")
            db.execute("""CREATE TABLE IF NOT EXISTS wallet_blocks (
                chain TEXT NOT NULL, height INTEGER NOT NULL, hash TEXT NOT NULL,
                stamp INTEGER NOT NULL, state TEXT NOT NULL, PRIMARY KEY(chain, height))""")
            db.execute("""CREATE TABLE IF NOT EXISTS wallet_outbox (
                id TEXT PRIMARY KEY, chain TEXT NOT NULL, event TEXT NOT NULL,
                delivered INTEGER NOT NULL DEFAULT 0)""")
            db.execute("CREATE INDEX IF NOT EXISTS wallet_delivery ON wallet_outbox(chain, delivered)")
            db.execute("""CREATE TABLE IF NOT EXISTS wallet_observations (
                chain TEXT NOT NULL, height INTEGER NOT NULL, id TEXT NOT NULL, PRIMARY KEY(chain, height, id))""")

    @staticmethod
    def _sorted_sets(config):
        users = {}
        for address, watch in config.watched.items():
            users[address] = watch.model_dump(mode="json") | {
                key: sorted(getattr(watch, key)) for key in ("known_spenders", "denylist", "address_book")
            }
        return {"watched": users, "nft_assets": sorted(config.nft_assets), "contracts": {
            address: {"deployment": ledger.deployment,
                      "writer_changes": None if ledger.writer_changes is None else sorted(ledger.writer_changes)}
            for address, ledger in config.contracts.items()
        }}

    @contextmanager
    def write(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db

    def queue(self, db, event, *, observe=False):
        db.execute("INSERT OR IGNORE INTO wallet_outbox(id, chain, event) VALUES (?, ?, ?)",
                   (event.id, self.chain, event.model_dump_json()))
        if observe:
            db.execute("INSERT OR IGNORE INTO wallet_observations VALUES (?, ?, ?)",
                       (self.chain, event.details.block_number, event.id))

    def _recover(self, db, cursor, tip, latest):
        height = tip["height"]
        for ancestor in range(min(height, latest), max(self.config.start - 1, height - self.config.recovery) - 1, -1):
            saved = db.execute("SELECT * FROM wallet_blocks WHERE chain=? AND height=?",
                               (self.chain, ancestor)).fetchone()
            if saved and saved["hash"] == hex_value(self.rpc.block(ancestor)["hash"]):
                if ancestor == height:
                    return tip
                epoch = cursor["epoch"] + 1
                for observation in db.execute(
                    """SELECT o.id, b.height, b.hash, b.stamp FROM wallet_observations o
                       JOIN wallet_blocks b USING(chain, height) WHERE o.chain=? AND o.height>? ORDER BY o.height,o.id""",
                    (self.chain, ancestor),
                ):
                    block = dict(number=observation["height"], hash=observation["hash"], timestamp=observation["stamp"])
                    self.queue(db, event_for(self.chain, block, self.chain, "wallet_observation_orphaned", "medium",
                                             identity=[epoch, observation["id"]], related_event=observation["id"]))
                db.execute("DELETE FROM wallet_blocks WHERE chain=? AND height>?", (self.chain, ancestor))
                db.execute("DELETE FROM wallet_observations WHERE chain=? AND height>?", (self.chain, ancestor))
                db.execute("UPDATE wallet_cursor SET height=?, epoch=? WHERE chain=?", (ancestor, epoch, self.chain))
                return saved
        block = dict(number=height, hash=tip["hash"], timestamp=tip["stamp"])
        self.queue(db, event_for(self.chain, block, self.chain, "wallet_reorg_recovery_blocked", "critical"))
        db.execute("UPDATE wallet_cursor SET blocked=1 WHERE chain=?", (self.chain,))
        self.health = "wallet_reorg_recovery_blocked"
        return None

    def step(self):
        if self.rpc.chain_id() != self.config.chain_id or hex_value(self.rpc.block(0)["hash"]) != self.config.genesis:
            raise Unavailable("wallet_chain_identity_mismatch")
        latest = self.rpc.height()
        target = latest - self.config.confirmations + 1
        for _ in range(self.config.batch):
            if not self._advance(latest, target):
                break

    def _advance(self, latest, target):
        with self.write() as db:
            cursor = db.execute("SELECT * FROM wallet_cursor WHERE chain=?", (self.chain,)).fetchone()
            if cursor is None:
                height = self.config.start - 1
                if latest < height:
                    self.health = "waiting_for_start"
                    return False
                block = self.rpc.block(height)
                db.execute("INSERT INTO wallet_cursor VALUES (?, ?, ?, 0, 0)", (self.chain, self.policy, height))
                db.execute("INSERT INTO wallet_blocks VALUES (?, ?, ?, ?, '{}')",
                           (self.chain, height, hex_value(block["hash"]), block["timestamp"]))
                cursor = db.execute("SELECT * FROM wallet_cursor WHERE chain=?", (self.chain,)).fetchone()
            if cursor["policy"] != self.policy:
                raise Unavailable("wallet_checkpoint_configuration_changed")
            if cursor["blocked"]:
                self.health = "wallet_reorg_recovery_blocked"
                return False
            tip = db.execute("SELECT * FROM wallet_blocks WHERE chain=? AND height=?",
                             (self.chain, cursor["height"])).fetchone()
            tip = self._recover(db, cursor, tip, latest)
            if tip is None:
                return False
            epoch = db.execute("SELECT epoch FROM wallet_cursor WHERE chain=?", (self.chain,)).fetchone()[0]
            height = tip["height"] + 1
            self.checkpoint = height - 1
            self.lag = max(0, target - height + 1)
            self.health = "healthy"
            if height > target:
                return False
            block = self.rpc.block(height, full=True)
            if block["number"] != height or hex_value(block["parentHash"]) != tip["hash"]:
                raise Unavailable("wallet_canonical_view_changed")
            state = json.loads(tip["state"])
            events = self.detect(self.chain, block, state)
            if hex_value(self.rpc.block(height)["hash"]) != hex_value(block["hash"]):
                raise Unavailable("wallet_canonical_view_changed")
            for event in events:
                previous = db.execute("SELECT 1 FROM wallet_outbox WHERE id=?", (event.id,)).fetchone()
                self.queue(db, event, observe=True)
                if previous:
                    self.queue(db, event_for(self.chain, block, self.chain, "wallet_observation_restored", "info",
                                             identity=[epoch, event.id], related_event=event.id))
            db.execute("INSERT INTO wallet_blocks VALUES (?, ?, ?, ?, ?)",
                       (self.chain, height, hex_value(block["hash"]), block["timestamp"], json.dumps(state)))
            db.execute("UPDATE wallet_cursor SET height=? WHERE chain=?", (height, self.chain))
            cutoff = height - self.config.recovery
            db.execute("DELETE FROM wallet_blocks WHERE chain=? AND height<?", (self.chain, cutoff))
            db.execute("DELETE FROM wallet_observations WHERE chain=? AND height<?", (self.chain, cutoff))
            self.lag -= 1
            self.checkpoint = height
            return True

    def deliver(self, sink):
        with closing(sqlite3.connect(self.path)) as db:
            batch = db.execute(
                "SELECT id,event FROM wallet_outbox WHERE chain=? AND delivered=0 ORDER BY rowid LIMIT ?",
                (self.chain, self.config.batch),
            ).fetchall()
        self.delivery_backlog = len(batch)
        for identifier, payload in batch:
            sink(SecurityEvent.model_validate_json(payload))
            with self.write() as db:
                db.execute("UPDATE wallet_outbox SET delivered=1 WHERE id=?", (identifier,))
            self.delivered += 1
            self.delivery_backlog -= 1

    async def run(self):
        last_status = None
        last_report = 0.0
        while True:
            try:
                await asyncio.to_thread(self.step)
            except Unavailable as exc:
                self.health = str(exc)
            except Exception:
                self.health = "wallet_processing_error"
            now = monotonic()
            if self.health != last_status or now - last_report >= 60:
                LOG.warning("wallet_watcher status=%s lag_blocks=%s", self.health, self.lag)
                last_status, last_report = self.health, now
            await asyncio.sleep(self.config.poll_seconds)

    async def dispatch(self, sink):
        while True:
            try:
                await asyncio.to_thread(self.deliver, sink)
                self.delivery_error = False
            except Exception:
                self.delivery_error = True
                LOG.error("wallet_evidence_delivery_retry")
            await asyncio.sleep(self.config.poll_seconds)
