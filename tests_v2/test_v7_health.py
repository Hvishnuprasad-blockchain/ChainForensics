"""Defensive tests for independent health state, delivery, and recovery."""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from cf_v2.health.components import Deployment, Heartbeat, HeartbeatStore
from cf_v2.health.sentinel import Sentinel, SentinelAlert, SentinelImporter
from tests_v2.test_v7_correlation import build

UTC = datetime(2026, 1, 1, tzinfo=timezone.utc)


def heartbeat(n, *, component="main_alerts", status="healthy", boot="boot", instance="instance", launched=0., **extra):
    return Heartbeat(component=component, instance=instance, boot=boot, launched=launched, monotonic=float(n),
                     observed=UTC + timedelta(seconds=n), status=status, work=extra.pop("work", "idle"), **extra)


def advance(sentinel, now):
    sentinel.sweep(float(now), UTC + timedelta(seconds=now))


def alerts(sentinel):
    with sentinel.write() as db:
        return [SentinelAlert.model_validate_json(row[0])
                for row in db.execute("SELECT payload FROM sentinel_outbox ORDER BY rowid")]


def make_sentinel(tmp_path, *enabled):
    beats = HeartbeatStore(tmp_path / "beats.sqlite3")
    path = tmp_path / "sentinel.sqlite3"
    config = Deployment(enabled=frozenset(enabled or ("main_alerts",)))
    return beats, Sentinel(beats, path, config, "boot")


def test_independent_restart_recovery_and_dedup(tmp_path):
    beats, sentinel = make_sentinel(tmp_path)
    beats.record(heartbeat(0))
    advance(sentinel, 1)
    advance(sentinel, 8)
    assert [(alert.reason, alert.transition) for alert in alerts(sentinel)] == [("stale", "open")]
    resumed = Sentinel(beats, sentinel.path, sentinel.config, "boot")
    advance(resumed, 9)
    assert len(alerts(resumed)) == 1
    beats.record(heartbeat(9, instance="new", launched=9.))
    advance(resumed, 9)
    advance(resumed, 10)
    assert resumed.active() == {"main_alerts"}
    advance(resumed, 11)
    assert resumed.active() == set()
    assert [alert.transition for alert in alerts(resumed)] == ["open", "recovered"]


@pytest.mark.parametrize(("kwargs", "reason"), [
    (dict(work="busy", pending_since=0., progress=0.), "stalled"),
    (dict(work="busy", oldest_seconds=6.), "queue_lag"),
    (dict(work="busy", lag_blocks=9), "block_lag"),
    (dict(dropped=2), "dropped"),
    (dict(status="failed"), "failed"),
])
def test_signal_confirmation_with_live_heartbeats(tmp_path, kwargs, reason):
    beats, sentinel = make_sentinel(tmp_path)
    beats.record(heartbeat(0))
    advance(sentinel, 0)
    beats.record(heartbeat(7, **kwargs))
    advance(sentinel, 7)
    beats.record(heartbeat(7.5, **kwargs))
    advance(sentinel, 7.5)
    assert [item.reason for item in alerts(sentinel)] == [reason]


def test_startup_grace_stale_clock_and_disabled(tmp_path):
    beats, sentinel = make_sentinel(tmp_path)
    beats.record(heartbeat(0, component="desktop_delivery", status="failed"))
    advance(sentinel, 0)
    advance(sentinel, 5)
    assert alerts(sentinel) == []
    beats.record(heartbeat(6, boot="retired"))
    advance(sentinel, 6)
    assert [(item.component, item.reason) for item in alerts(sentinel)] == [("main_alerts", "clock_anomaly")]


def test_notification_and_evidence_settle_independently(tmp_path):
    beats, sentinel = make_sentinel(tmp_path)
    beats.record(heartbeat(0, status="failed"))
    sentinel.sweep()
    # Use current host clock for retry scheduling, with a deliberately unavailable heartbeat store.
    sentinel.heartbeats = HeartbeatStore(tmp_path / "unavailable.sqlite3", create=False)
    sentinel.sweep()
    delivered = []

    async def provider(payload):
        delivered.append(SentinelAlert.model_validate_json(payload))

    assert asyncio.run(sentinel.deliver_one(provider))
    assert delivered[0].reason == "store_unavailable"
    path, logger, _ = build(tmp_path)
    importer = SentinelImporter(sentinel.path, logger)
    importer.step()
    importer.step()
    assert importer.accepted == 1
    assert len(logger.commitments()) == 1
    logger.run_ready()
    assert logger.commitments()[0].state == "confirmed"
    assert not asyncio.run(sentinel.deliver_one(provider))


def test_delivery_failure_has_bounded_retry_and_no_recursive_alert(tmp_path):
    _, sentinel = make_sentinel(tmp_path)
    sentinel.heartbeats = HeartbeatStore(tmp_path / "unavailable.sqlite3", create=False)
    sentinel.sweep()

    async def unavailable(_payload):
        raise OSError("fixture unavailable")

    for _attempt in range(4):
        assert asyncio.run(sentinel.deliver_one(unavailable))
        with sentinel.write() as db:
            db.execute("UPDATE sentinel_outbox SET due=0")
    assert not asyncio.run(sentinel.deliver_one(unavailable))
    assert len(alerts(sentinel)) == 1


def test_reporter_marks_worker_failure_and_keeps_finite_eof_visible(tmp_path):
    from cf_v2.health.components import Reporter, Sample

    store = HeartbeatStore(tmp_path / "beats.sqlite3")
    policy = Deployment(enabled=frozenset({"flow_replay", "flow_detector"}), heartbeat_interval=.01)
    reporter = Reporter(store, policy, "boot")

    async def exercise():
        async def failing():
            raise RuntimeError("fixture worker failed")

        async def complete():
            await asyncio.sleep(.01)

        with pytest.raises(RuntimeError):
            await reporter.track("flow_detector", failing, lambda: Sample(work="busy"))
        task = asyncio.create_task(reporter.track(
            "flow_replay", complete, lambda: Sample(work="idle", checkpoint="finished"), finite=True
        ))
        for _ in range(50):
            snapshot = store.latest("boot")
            if snapshot.get("flow_replay") and snapshot["flow_replay"].work == "complete":
                break
            await asyncio.sleep(.01)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await reporter.track("rpc_jsonl", complete, lambda: Sample(work="idle"))

    asyncio.run(exercise())
    latest = store.latest("boot")
    assert latest["flow_replay"].work == "complete"
    assert latest["flow_detector"].status == "failed"
    assert "rpc_jsonl" not in latest


def test_invalid_health_configuration_and_generation_samples(tmp_path):
    from pydantic import ValidationError
    from cf_v2.health.components import configured_deployment, dedicated_path

    with pytest.raises(ValidationError):
        Deployment(enabled=frozenset({"unregistered"}))
    with pytest.raises(ValueError):
        dedicated_path("relative.db")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(Deployment(enabled=frozenset({"main_alerts"})).model_dump_json(), encoding="utf-8")
    assert configured_deployment({"CF_V7_HEALTH_MANIFEST": str(manifest)}).enabled == {"main_alerts"}
    manifest.write_text("x" * 32770, encoding="utf-8")
    with pytest.raises(ValueError):
        configured_deployment({"CF_V7_HEALTH_MANIFEST": str(manifest)})
    with pytest.raises(ValidationError):
        heartbeat(1, progress=2.)
    store = HeartbeatStore(tmp_path / "beat.sqlite3")
    store.record(heartbeat(4))
    store.record(heartbeat(3))
    assert store.latest("boot")["main_alerts"].monotonic == 4


def test_process_evaluator_delivery_loops_service_pending_rows(tmp_path):
    sentinel = Sentinel(HeartbeatStore(tmp_path / "missing.sqlite3", create=False), tmp_path / "sentinel.sqlite3",
                        Deployment(enabled=frozenset(), sweep_seconds=.02), "boot")
    delivered = []

    async def exercise():
        async def accept(payload):
            delivered.append(SentinelAlert.model_validate_json(payload))

        tasks = [asyncio.create_task(sentinel.evaluate_loop()), asyncio.create_task(sentinel.delivery_loop(accept))]
        try:
            for _ in range(50):
                if delivered:
                    return
                await asyncio.sleep(.02)
            pytest.fail("No independent heartbeat-store alert")
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(exercise())
    assert len(delivered) == 1 and delivered[0].component == "heartbeat_store"


def test_standalone_entrypoint_uses_send_only_transport(tmp_path, monkeypatch):
    from time import monotonic

    from cf_v2.health import sentinel as runtime
    from cf_v2.health.components import local_boot, utc_now

    store = HeartbeatStore(tmp_path / "beats.sqlite3")
    manifest = tmp_path / "deployment.json"
    manifest.write_text(Deployment(enabled=frozenset({"main_alerts"}), sweep_seconds=.02).model_dump_json(),
                        encoding="utf-8")
    started = monotonic()
    store.record(Heartbeat(component="main_alerts", instance="fixture", boot=local_boot(),
                           launched=started, monotonic=started, observed=utc_now(), status="failed", work="unknown"))
    outgoing = []

    class Sender:
        def __init__(self, *_args, **_kwargs):
            self.client = self
        async def send(self, message):
            outgoing.append(message)
        async def aclose(self):
            return None

    monkeypatch.setattr(runtime, "TelegramSender", Sender)
    env = {"V2_HEALTH": "on", "CF_V7_HEARTBEAT_DB": str(tmp_path / "beats.sqlite3"),
           "CF_V7_SENTINEL_DB": str(tmp_path / "sentinel.sqlite3"), "CF_V7_HEALTH_MANIFEST": str(manifest),
           "V2_TELEGRAM_BOT_TOKEN": "fixture", "V2_TELEGRAM_ALLOWED_CHAT_IDS": "1"}

    async def exercise():
        task = asyncio.create_task(runtime.serve(env))
        try:
            for _ in range(70):
                if outgoing:
                    return
                await asyncio.sleep(.02)
            pytest.fail("Standalone sentinel did not send the independently generated alert")
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(exercise())
    assert len(outgoing) == 1 and "main_alerts failed" in outgoing[0]


def test_sweep_samples_clock_after_reading_a_concurrent_heartbeat(tmp_path, monkeypatch):
    from cf_v2.health import sentinel as runtime

    beats, sentinel = make_sentinel(tmp_path)
    beats.record(heartbeat(0))
    advance(sentinel, 0)
    clock = [9.]
    read = beats.latest

    def concurrent_read(boot):
        clock[0] = 9.1
        beats.record(heartbeat(clock[0]))
        return read(boot)

    monkeypatch.setattr(beats, "latest", concurrent_read)
    monkeypatch.setattr(runtime, "monotonic", lambda: clock[0])
    monkeypatch.setattr(runtime, "utc_now", lambda: UTC + timedelta(seconds=clock[0]))
    sentinel.sweep()
    assert alerts(sentinel) == []
