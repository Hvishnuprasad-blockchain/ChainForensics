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
