"""Gateway-hosted monitoring lifecycle and protected loopback alert feed."""

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from secrets import compare_digest
from time import time

from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route as StarletteRoute

from cf_v2.alerts import AlertConfig, AlertStore, DeliveryWorkers
from cf_v2.flags import LoggingMode, Switch
from cf_v2.gateway.policy import Route
from cf_v2.monitoring import (
    Ingestion, ReplaySource, RPCConfig, RPCMonitor, RPCTelemetry, capture_lab, cicids_records, flow_detector, replay,
)
from cf_v2.notification_channels import SMTP, Telegram, desktop

LOG = logging.getLogger(__name__)
ALERT_PATH = "/api/v2/alerts/stream"
ALERT_ROUTE = Route(ALERT_PATH, permission="read", transport="sse")
INTERNAL_HEADER = "x-cf-v5-stream"


def alert_path(env):
    path = env.get("CF_V5_ALERT_DB")
    if not path or not Path(path).is_absolute() or Path(path).suffix != ".sqlite3":
        raise ValueError("CF_V5_ALERT_DB requires a dedicated absolute .sqlite3 path")
    return path


def stream_route(path, key):
    if not key:
        raise ValueError("Alert upstream requires the gateway boot capability")

    async def feed(request: Request):
        supplied = request.headers.get(INTERNAL_HEADER, "")
        if not supplied.isascii() or not compare_digest(key, supplied):
            return Response(status_code=403)

        async def snapshots():
            store = await asyncio.to_thread(AlertStore, path, AlertConfig())
            previous = None
            while True:
                groups = await asyncio.to_thread(store.snapshot, 12)
                data = json.dumps([group.model_dump(mode="json") for group in groups], separators=(",", ":"))
                if data != previous:
                    yield f"data: {data}\n\n"
                    previous = data
                else:
                    yield ": keepalive\n\n"
                await asyncio.sleep(1)

        return StreamingResponse(snapshots(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    return StarletteRoute(ALERT_PATH, feed, methods=["GET"])


class LiveService:
    def __init__(self, flags, env, evidence):
        self.evidence = evidence
        self.pending = asyncio.Queue(1024)
        self.dropped = 0
        self.errors = 0
        self.flags, self.env = flags, env
        self.store = None
        self.telegram = None
        self.workers = None
        if flags.alerts == Switch.ON:
            self.configure_alerts()
        self.ingestions = []
        self.correlation = None
        if flags.correlation == Switch.ON:
            from cf_v2.correlation import Correlation, CorrelationConfig

            if self.store is None or flags.logging_mode != LoggingMode.SYNCHRONOUS:
                raise ValueError("Correlation requires V5 alerts and synchronous V2 evidence")
            path = Path(env["CF_V7_CORRELATION_DB"])
            if not path.is_absolute() or path.suffix != ".sqlite3" or path.resolve() == Path(self.store.path).resolve():
                raise ValueError("Correlation requires a dedicated absolute .sqlite3 path")
            config = CorrelationConfig.model_validate_json(env.get("CF_V7_CORRELATION_CONFIG", "{}"))
            self.correlation = Correlation(path, env["CF_GATEWAY_EVIDENCE_DB"], config)
        self.wallet = None
        if flags.wallet_watch == Switch.ON:
            self.wallet = self.configure_wallet()
        if flags.live_monitor == Switch.ON:
            from chainforensics.model import load_detector

            detector = flow_detector(load_detector(env["CF_V5_DETECTOR"]))
            self.flow = Ingestion(int(env.get("CF_V5_QUEUE_CAPACITY", "256")), detector, self.submit)
            self.replay_path = Path(env["CF_V5_REPLAY_CSV"])
            if not self.replay_path.is_file():
                raise FileNotFoundError(self.replay_path)
            self.ingestions.append((self.flow, self.replay_flow))
        if flags.rpc_monitor == Switch.ON:
            rpc = RPCMonitor(RPCConfig.model_validate_json(env.get("CF_V5_RPC_CONFIG", "{}")))
            self.rpc = Ingestion(int(env.get("CF_V5_QUEUE_CAPACITY", "256")), rpc.detect, self.submit)
            self.capture_interface = env.get("CF_V5_CAPTURE_INTERFACE")
            rpc_path = env.get("CF_V5_RPC_JSONL")
            if bool(self.capture_interface) == bool(rpc_path):
                raise ValueError("Configure exactly one authorized RPC telemetry source")
            if rpc_path:
                self.rpc_path = Path(rpc_path)
                if not self.rpc_path.is_file():
                    raise FileNotFoundError(self.rpc_path)
                self.ingestions.append((self.rpc, self.read_rpc))
            else:
                self.capture_scope = env["CF_V5_CAPTURE_NETWORK"]
                self.ingestions.append((self.rpc, self.capture_rpc))

    def configure_alerts(self):
        env = self.env
        config = AlertConfig.model_validate_json(env.get("CF_V5_ALERT_CONFIG", "{}"))
        token, chats = env.get("V2_TELEGRAM_BOT_TOKEN"), env.get("V2_TELEGRAM_ALLOWED_CHAT_IDS")
        if bool(token) != bool(chats):
            raise ValueError("Telegram configuration requires both token and allowlist")
        providers = {}
        if env.get("CF_V5_SMTP_HOST"):
            smtp = SMTP(env["CF_V5_SMTP_HOST"], int(env.get("CF_V5_SMTP_PORT", "465")),
                        env["CF_V5_SMTP_USER"], env["CF_V5_SMTP_PASSWORD"], env["CF_V5_SMTP_FROM"],
                        tuple(env["CF_V5_SMTP_RECIPIENTS"].split(",")),
                        mode=env.get("CF_V5_SMTP_MODE", "tls"))
            providers["smtp"] = smtp.send
        if env.get("CF_V5_DESKTOP") == "on":
            providers["desktop"] = desktop
        self.store = AlertStore(alert_path(env), config, (*providers, "telegram") if token else providers)
        self.workers = DeliveryWorkers(self.store, providers)
        if token:
            self.telegram = Telegram(token, chats.split(","), self.store, self.submit, self.workers.reserve)
            providers["telegram"] = self.telegram.send

    def configure_wallet(self):
        from cf_v2.hash_provider import HashProvider
        from cf_v2.wallet_detectors import WalletDetectors
        from cf_v2.wallet_watcher import RPC, WalletWatcher, WatchConfig
        from web3 import Web3

        env = self.env
        if self.store is None:
            raise ValueError("Wallet monitoring requires V5 alerts")
        config = WatchConfig.model_validate_json(env["CF_V6_WALLET_CONFIG"])
        path = Path(env["CF_V6_WALLET_DB"])
        evidence_path = Path(env["CF_GATEWAY_EVIDENCE_DB"])
        if (not path.is_absolute() or path.suffix != ".sqlite3" or
                path.resolve() in {evidence_path.resolve(), Path(alert_path(env)).resolve()}):
            raise ValueError("Wallet monitoring requires a dedicated absolute .sqlite3 path")
        ledger_address = env["CF_V2_LEDGER_ADDRESS"].lower()
        if config.chain_id != int(env["CF_V2_LEDGER_CHAIN_ID"]):
            raise ValueError("Wallet and evidence ledgers must use the same chain")
        signer = Web3().eth.account.from_key(env["CF_GATEWAY_LEDGER_SIGNER"]).address.lower()
        if config.operator and config.operator != signer:
            raise ValueError("Operator must be the configured evidence signer")
        rpc = RPC(env["CF_V2_LEDGER_RPC_URL"], config)
        detectors = WalletDetectors(config, rpc, evidence_path=evidence_path,
                                    provider=HashProvider.from_flags(self.flags), ledger_address=ledger_address,
                                    anchor_signer=signer,
                                    artifact=env["CF_V2_LEDGER_ARTIFACT"])
        return WalletWatcher(path, config, rpc, detectors)

    def submit(self, event):
        try:
            self.pending.put_nowait((event, time()))
        except asyncio.QueueFull:
            self.dropped += 1
            if self.dropped & (self.dropped - 1) == 0:
                LOG.error("v5_evidence_drop_newest count=%d", self.dropped)

    def persist_one(self, event, detected):
        self.evidence.logger.accept(event.id, event.model_dump(mode="json"))
        if self.store and event.layer in {"flow", "rpc", "wallet"}:
            self.store.aggregate(event, detected=detected)

    async def persist(self):
        while True:
            event, detected = await self.pending.get()
            try:
                await asyncio.to_thread(self.persist_one, event, detected)
            except Exception:
                self.errors += 1
                LOG.error("v5_evidence_persistence_error")
                self.evidence.mark_unhealthy()
            finally:
                self.pending.task_done()

    async def replay_flow(self):
        env = self.env
        start = datetime.fromisoformat(env.get("CF_V5_REPLAY_START", "2017-07-03T00:00:00+00:00"))
        if start.utcoffset() is None:
            raise ValueError("Replay start requires a UTC offset")
        source = ReplaySource("cicids2017", self.replay_path.name)
        records = cicids_records(self.replay_path, source, limit=int(env.get("CF_V5_REPLAY_LIMIT", "1000")),
                                 start=start.astimezone(timezone.utc))
        await replay(records, self.flow, seed=int(env.get("CF_V5_REPLAY_SEED", "42")),
                     mean_gap=float(env.get("CF_V5_REPLAY_GAP", "0.01")))

    async def read_rpc(self):
        with self.rpc_path.open("rb") as stream:
            while True:
                position = stream.tell()
                line = await asyncio.to_thread(stream.readline, 8193)
                if not line or not line.endswith(b"\n") and len(line) < 8193:
                    stream.seek(position)
                    await asyncio.sleep(0.25)
                    continue
                if len(line) > 8192:
                    while line and not line.endswith(b"\n"):
                        line = await asyncio.to_thread(stream.readline, 8193)
                    self.rpc.metrics.errors += 1
                    continue
                try:
                    self.rpc.offer(RPCTelemetry.model_validate_json(line))
                except ValueError:
                    self.rpc.metrics.errors += 1
                    LOG.warning("v5_rpc_invalid_telemetry")

    async def capture_rpc(self):
        while True:
            observations = await asyncio.to_thread(capture_lab, self.capture_interface, self.capture_scope, 2, 256)
            for observation in observations:
                self.rpc.offer(observation)

    @staticmethod
    async def supervise(job):
        try:
            await job()
        except Exception:
            LOG.error("v5_monitor_worker_stopped")

    @asynccontextmanager
    async def lifespan(self):
        jobs = [self.persist]
        if self.correlation:
            jobs.extend((self.correlation.run, self.publish_campaigns))
        if self.wallet:
            jobs.extend((self.wallet.run, self.dispatch_wallet))
        for ingestion, producer in self.ingestions:
            jobs.extend((ingestion.run, producer))
        if self.workers:
            jobs.extend(self.delivery_job(channel) for channel in self.workers.providers)
        if self.telegram:
            jobs.append(self.telegram.poll)
        tasks = [asyncio.create_task(self.supervise(job)) for job in jobs]
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if self.telegram:
                await self.telegram.client.aclose()

    async def dispatch_wallet(self):
        def sink(event):
            self.persist_one(event, time())

        await self.wallet.dispatch(sink)

    async def publish_campaigns(self):
        while True:
            try:
                await asyncio.to_thread(self.correlation.publish, self.evidence.logger, self.store)
            except Exception:
                LOG.warning("v7_campaign_delivery_retry")
            await asyncio.sleep(.1)

    def delivery_job(self, channel):
        async def job():
            await self.workers.run(channel)
        return job
