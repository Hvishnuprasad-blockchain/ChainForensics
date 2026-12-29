"""Deterministic V5 fixtures. Every database is disposable."""

import asyncio
import smtplib
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from time import time
from types import SimpleNamespace

import httpx
import pytest
from starlette.applications import Starlette

from cf_v2.alerts import AlertConfig, AlertStore, DeliveryFailure, DeliveryWorkers
from cf_v2.flags import Flags, Switch
from cf_v2.live_service import ALERT_PATH, INTERNAL_HEADER, LiveService, stream_route
from cf_v2.monitoring import (
    FlowRecord, Ingestion, ReplaySource, RPCConfig, RPCMonitor, RPCTelemetry, capture_lab, cicids_records,
    flow_detector, replay,
)
from cf_v2.notification_channels import SMTP, Telegram, desktop
from cf_v2.security_event import EventEntity, RedactedDetails, SecurityEvent

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
SOURCE = EventEntity(kind="ip", value="192.0.2.1")


def event(index, *, source=SOURCE, kind="rpc_transaction_burst", timestamp=START, severity="critical"):
    return SecurityEvent(id=f"fixture-{index}", ts=timestamp, layer="rpc", entity=source, type=kind,
                         severity=severity, confidence=0.8, stage="execution",
                         details=RedactedDetails(), incident_ref=None)


def test_rpc_rules_and_boundary():
    config = RPCConfig(raw_transaction_threshold=2, authentication_threshold=2, window_seconds=10,
                       privileged_sources=(SOURCE,))
    monitor = RPCMonitor(config)

    def detect(index, seconds, kind="rpc_request", method=None, port=None, source=SOURCE):
        return monitor.detect(RPCTelemetry(id=f"rpc-{index}", ts=START + timedelta(seconds=seconds), kind=kind,
                                          method=method, destination_port=port, source=source))

    assert not detect(0, 0, method="debug_traceTransaction")
    assert not detect(1, 0, method="eth_blockNumber")
    outsider = EventEntity(kind="ip", value="192.0.2.2")
    assert detect(2, 0, method="personal_listAccounts", source=outsider)[0].type == "rpc_privileged_namespace"
    assert not detect(3, 0, method="eth_sendRawTransaction")
    assert not detect(4, 10, method="eth_sendRawTransaction")
    assert detect(5, 11, method="eth_sendRawTransaction")[0].type == "rpc_transaction_burst"
    assert not detect(6, 11, "auth_failure")
    assert detect(7, 11, "auth_failure")[0].type == "rpc_repeated_auth_failure"
    for port in (8545, 8545, 8546):
        assert not detect(f"port-{port}", 11, "connection_attempt", port=port)
    finding, = detect(8, 12, "connection_attempt", port=30303)
    assert finding.layer == "rpc" and finding.type == "rpc_port_probe"
    assert finding.details.destination_port == 30303
    with pytest.raises(ValueError):
        RPCConfig(window_seconds=0)
    with pytest.raises(ValueError):
        detect(9, 0)


def test_replay_seed_and_overflow():
    async def exercise():
        delays = []
        accepted = []
        queue = Ingestion(2, lambda row: (row,), accepted.append)
        assert queue.offer(1) and queue.offer(2) and not queue.offer(3)
        assert queue.depth == 2 and queue.metrics.dropped == 1
        worker = asyncio.create_task(queue.run())
        await queue.queue.join()

        async def sleep(delay):
            delays.append(delay)
            await asyncio.sleep(0)

        await replay((4,), queue, seed=7, sleep=sleep)
        assert accepted == [1, 2, 4]
        assert queue.depth == 0 and queue.metrics.accepted == 3
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
        return delays

    assert asyncio.run(exercise()) == asyncio.run(exercise())


def test_cicids_header_normalization(tmp_path):
    from chainforensics.features import FEATURE_COLUMNS

    path = tmp_path / "fixture.csv"
    path.write_text(",".join(" " + name for name in FEATURE_COLUMNS) + "\n"
                    + ",".join("0" for _ in FEATURE_COLUMNS) + "\n", encoding="utf-8")
    source = ReplaySource("cicids2017", "fixture")
    record, = cicids_records(path, source, limit=1, start=START)
    assert tuple(record.features) == tuple(FEATURE_COLUMNS)
    assert record.source == source


def test_concurrent_grouping(tmp_path):
    store = AlertStore(tmp_path / "alerts.sqlite3", AlertConfig(), ["telegram"])
    with ThreadPoolExecutor(max_workers=8) as pool:
        identifiers = list(pool.map(lambda index: store.aggregate(event(index)), range(1000)))
    assert len(set(identifiers)) == 1
    assert store.aggregate(event(1)) == identifiers[0]
    group, = store.snapshot()
    assert group.count == 1000
    assert group.channels == {"dashboard": "visible", "telegram": "queued",
                              "smtp": "unavailable", "desktop": "unavailable"}
    low = store.aggregate(event(1001, source=EventEntity(kind="ip", value="192.0.2.2"), severity="low"))
    different_type = store.aggregate(event(1002, kind="rpc_port_probe"))
    different_window = store.aggregate(event(1003, timestamp=START + timedelta(seconds=60)))
    assert len({identifiers[0], low, different_type, different_window}) == 4
    assert next(item for item in store.snapshot() if item.id == low).channels == {"dashboard": "visible"}


def test_workers_isolation_retry_and_digest(tmp_path):
    config = AlertConfig(rate=2, rate_seconds=300.0, digest_seconds=0.001, retry_limit=1, backoff_seconds=0.001)
    store = AlertStore(tmp_path / "alerts.sqlite3", config, ["telegram", "smtp"])
    for i in range(2):
        store.aggregate(event(i, kind=f"notice-{i}"), now=time() - 1)
    sent = []

    async def healthy(payload):
        sent.append(payload)

    async def broken(_payload):
        raise TimeoutError()

    async def exercise():
        workers = DeliveryWorkers(store, {"smtp": healthy, "telegram": broken})
        await asyncio.gather(workers.step("smtp"), workers.step("telegram"))
        await asyncio.sleep(0.01)
        assert not await workers.step("telegram")
        assert store.metrics()["telegram", "deferred"] == 2
        workers.sent_at.clear()
        assert await workers.step("telegram")
    asyncio.run(exercise())
    assert len(sent) == 1 and sent[0].count('"alert"') == 2
    assert store.metrics()["telegram", "dead_letter"] == 2
    with store.transaction(write=False) as db:
        assert db.execute("SELECT count(*) FROM v5_delivery WHERE channel='smtp' AND t_send_ack IS NOT NULL").fetchone()[0] == 2
        assert db.execute("SELECT count(*) FROM v5_delivery WHERE channel='telegram' AND t_send_ack IS NOT NULL").fetchone()[0] == 0


def test_telegram_authorization_and_restart(tmp_path):
    store = AlertStore(tmp_path / "alerts.sqlite3", AlertConfig())
    results = []
    token = "12:" + "fixture"

    async def exercise():
        bot = Telegram(token, ["123"], store, results.append, lambda: True)
        outgoing = []

        async def api(method, data):
            outgoing.append((method, data))

        bot.api = api
        for i, chat, command in [(1, 666, "/help"), (2, 123, "/invalid"), (3, 123, "/help"), (4, 123, "/status")]:
            await bot.process({"update_id": i, "message": {"chat": {"id": chat}, "text": command}})
        restarted = Telegram(token, ["123"], store, results.append, lambda: True)
        await restarted.process({"update_id": 3, "message": {"chat": {"id": 123}, "text": "/help"}})
        assert restarted.cursor() == 5
        assert len(outgoing) == 1
        await bot.client.aclose()
        await restarted.client.aclose()
    asyncio.run(exercise())
    assert [item.type for item in results] == ["telegram_chat_denied", "telegram_command_denied",
                                               "telegram_command_limited", "telegram_replay"]
    assert all(item.layer == "gateway" and item.entity.value == "telegram-redacted" for item in results)


def test_smtp_requires_tls_before_login():
    calls = []

    class FakeSMTP:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            pass

        def starttls(self, *, context):
            assert context.check_hostname
            calls.append("tls")

        def login(self, *_args):
            calls.append("login")

        def send_message(self, _message):
            calls.append("deliver")

    smtp = SMTP("mail.example.test", 587, "fixture", "placeholder", "from@example.test",
                ("to@example.test",), mode="starttls", factory=FakeSMTP)
    asyncio.run(smtp.send("fixture alert"))
    assert calls == ["tls", "login", "deliver"]


def test_alert_upstream_denies_direct_requests(tmp_path):
    app = Starlette(routes=[stream_route(tmp_path / "alerts.sqlite3", "fixture-boot-key")])

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assert (await client.get(ALERT_PATH)).status_code == 403
            assert (await client.get(ALERT_PATH, headers={INTERNAL_HEADER: "wrong"})).status_code == 403
    asyncio.run(exercise())


def test_provider_timeout_and_channel_capacity(tmp_path):
    config = AlertConfig(capacity=1, retry_limit=0, timeout_seconds=0.01)
    store = AlertStore(tmp_path / "alerts.sqlite3", config, ["smtp", "desktop"])
    store.aggregate(event(1, kind="one"))
    store.aggregate(event(2, kind="two"))
    assert store.metrics()["smtp", "suppressed"] == 1

    async def slow(_):
        await asyncio.sleep(10)

    async def permanent(_):
        raise DeliveryFailure("desktop_unavailable", permanent=True)

    async def exercise():
        workers = DeliveryWorkers(store, {"smtp": slow, "desktop": permanent})
        await asyncio.gather(workers.step("smtp"), workers.step("desktop"))
        assert workers.failures == {"smtp": 1, "desktop": 1}
    asyncio.run(exercise())
    assert store.metrics()["desktop", "dead_letter"] == 1
    with store.transaction(write=False) as db:
        details = db.execute("SELECT failure,t_send_ack FROM v5_delivery WHERE state='dead_letter'").fetchall()
        assert {tuple(row) for row in details} == {("desktop_unavailable", None), ("delivery_timeout", None)}


def test_desktop_payload_stays_minimal(monkeypatch):
    import cf_v2.notification_channels as channels

    class Process:
        returncode = 0

        async def wait(self):
            return self.returncode

    async def spawn(*args, **_):
        payload = " ".join(args)
        assert "ChainForensics alert" in payload
        assert "Open the dashboard" in payload
        assert "fixture-private-material" not in payload
        return Process()

    monkeypatch.setattr(channels.asyncio, "create_subprocess_exec", spawn)
    asyncio.run(desktop('[{"alert":"fixture-private-material","severity":"high","count":3}]'))


def test_live_rpc_spool_lifecycle(tmp_path):
    class EvidenceFixture:
        def __init__(self):
            self.logger = self
            self.saved = []

        def accept(self, event_id, value):
            self.saved.append((event_id, value))

    spool = tmp_path / "telemetry.jsonl"
    record = RPCTelemetry(id="fixture-rpc", ts=START, source=SOURCE, kind="rpc_request", method="debug_fixture")
    spool.write_text("invalid\n" + record.model_dump_json() + "\n", encoding="utf-8")
    evidence = EvidenceFixture()
    service = LiveService(Flags(rpc_monitor=Switch.ON, alerts=Switch.ON),
                          {"CF_V5_RPC_JSONL": str(spool), "CF_V5_ALERT_DB": str(tmp_path / "alerts.sqlite3")},
                          evidence)

    async def exercise():
        async with service.lifespan():
            async with asyncio.timeout(4):
                while not service.store.snapshot():
                    await asyncio.sleep(0.01)
    asyncio.run(exercise())
    assert service.rpc.metrics.errors == 1
    assert evidence.saved[0][1]["type"] == "rpc_privileged_namespace"


def test_telegram_provider_failure_does_not_expose_token(tmp_path):
    store = AlertStore(tmp_path / "alerts.sqlite3", AlertConfig())

    async def exercise():
        bot = Telegram("12:" + "fixture", ["123"], store, lambda _: None, lambda: True)
        await bot.client.aclose()
        bot.client = httpx.AsyncClient(transport=httpx.MockTransport(
            lambda request: httpx.Response(401, text=request.url.path)))
        with pytest.raises(DeliveryFailure) as raised:
            await bot.api("getUpdates", {})
        assert raised.value.permanent
        assert "fixture" not in str(raised.value)
        await bot.client.aclose()
    asyncio.run(exercise())


def test_telegram_poll_uses_cursor_and_stops_on_permanent_provider_rejection(tmp_path):
    from unittest.mock import AsyncMock

    async def exercise():
        bot = Telegram("12:" + "fixture", ["123"], AlertStore(tmp_path / "alerts.sqlite3", AlertConfig()),
                       lambda _: None, lambda: True)
        update = {"update_id": 7, "message": {"chat": {"id": 123}, "text": "/help"}}
        assert bot.cursor() is None
        bot.api = AsyncMock(side_effect=[
            [update], {}, DeliveryFailure("telegram_rejected", permanent=True),
        ])
        await bot.poll()
        assert bot.api.await_args_list[2].args[1]["offset"] == 8
        await bot.client.aclose()
    asyncio.run(exercise())


def test_smtp_rejects_bad_credentials_and_unverified_certificates():
    class FailureSMTP:
        def __init__(self, *_args, **kwargs):
            assert kwargs["context"].check_hostname

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            pass

        def login(self, *_args):
            raise smtplib.SMTPAuthenticationError(535, b"provider fixture private text")

    smtp = SMTP("mail.example.test", 465, "fixture", "placeholder", "from@example.test",
                ("to@example.test",), factory=FailureSMTP)
    with pytest.raises(DeliveryFailure) as raised:
        smtp.deliver("fixture")
    assert raised.value.code == "smtp_rejected" and raised.value.permanent
    assert "private text" not in str(raised.value)

    with pytest.raises(ValueError):
        SMTP("mail.example.test", 25, "fixture", "placeholder", "from@example.test",
             ("to@example.test",), mode="plaintext")
    with pytest.raises(ValueError):
        SMTP("mail.example.test", 465, "fixture", "placeholder", "from@example.test",
             ("to@example.test\nBcc: fixture@example.test",))


def test_flow_detector_uses_existing_feature_contract():
    from chainforensics.features import FEATURE_COLUMNS

    fake = SimpleNamespace(
        cleaner=SimpleNamespace(transform=lambda frame: frame),
        model=SimpleNamespace(classes_=["BENIGN", "DDoS"], predict=lambda _: ["DDoS"],
                              predict_proba=lambda _: [[0.05, 0.95]]),
    )
    detect = flow_detector(fake)
    source = ReplaySource("synthetic", "fixture")
    features = dict.fromkeys(FEATURE_COLUMNS, 1)
    detection, = detect(FlowRecord("flow-fixture", START, source, features))
    assert detection.layer == "flow" and detection.confidence == 0.95
    assert detection.entity.value == "dataset:fixture"
    fake.model.predict = lambda _: ["BENIGN"]
    assert not detect(FlowRecord("flow-fixture", START, source, features, SOURCE))
    with pytest.raises(ValueError):
        detect(FlowRecord("flow-fixture", START, source, {"Flow Duration": 1}))


def test_optional_capture_keeps_only_scoped_headers(monkeypatch):
    ip, tcp = object(), object()
    packet = {ip: SimpleNamespace(src="192.0.2.1"), tcp: SimpleNamespace(dport=8545)}

    def sniff(**kwargs):
        assert not kwargs["store"]
        assert "src net 192.0.2.0/24 and dst net 192.0.2.0/24" in kwargs["filter"]
        assert kwargs["iface"] == "isolated"
        kwargs["prn"](packet)

    module = SimpleNamespace(IP=ip, TCP=tcp, sniff=sniff)
    monkeypatch.setitem(sys.modules, "scapy", SimpleNamespace(all=module))
    monkeypatch.setitem(sys.modules, "scapy.all", module)
    observation, = capture_lab("isolated", "192.0.2.0/24", 2, 5)
    assert observation.source == SOURCE and observation.destination_port == 8545
    assert observation.kind == "connection_attempt" and observation.method is None
    with pytest.raises(ValueError):
        capture_lab("isolated", "192.0.2.0/24", 0, 5)
