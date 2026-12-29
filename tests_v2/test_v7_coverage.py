"""Coverage visibility uses V4 authorization and never proxies to the V1 server."""

from types import SimpleNamespace
from time import monotonic

from starlette.testclient import TestClient

from cf_v2.gateway.app import Gateway, Settings
from cf_v2.gateway.evidence import Evidence
from cf_v2.health.components import Deployment, Heartbeat, HeartbeatStore, Reporter, utc_now
from cf_v2.health.coverage import COVERAGE_ROUTE, Coverage
from cf_v2.health.sentinel import Sentinel
from tests_v2.test_gateway import ORIGIN, RecordingLogger, bearer, creds


def test_coverage_authorization_freshness_and_static_boundary(tmp_path, creds):
    settings = Deployment(enabled=frozenset({"gateway", "flow_detector", "wallet_watcher", "main_alerts"}))
    beats = HeartbeatStore(tmp_path / "beats.sqlite3")
    reporter = Reporter(beats, settings, "fixture-boot")
    sentinel_path = tmp_path / "sentinel.sqlite3"
    sentinel = Sentinel(beats, sentinel_path, settings, reporter.boot)
    now = monotonic()
    stamp = utc_now()
    for name, status, age in (("gateway", "healthy", 0), ("flow_detector", "failed", 0),
                               ("wallet_watcher", "healthy", 20)):
        from datetime import timedelta

        beats.record(Heartbeat(component=name, instance=name, boot=reporter.boot, launched=now - 30,
                               monotonic=now - age, observed=stamp - timedelta(seconds=age),
                               status=status, work="idle"))
    sentinel.sweep(now, stamp)
    coverage = Coverage(reporter, sentinel_path)
    proxy = Gateway(Settings("monitor", "http://127.0.0.1:9", ORIGIN, frozenset(), creds),
                    Evidence(RecordingLogger()), coverage=coverage)
    path = COVERAGE_ROUTE.path
    client = TestClient(proxy.app, base_url=ORIGIN)
    assert client.get(path).status_code == 401
    assert client.get(path, headers=bearer(creds, ("operate",))).status_code == 403
    assert client.get(path + "?file=secret", headers=bearer(creds)).status_code == 422
    response = client.get(path, headers=bearer(creds))
    assert response.status_code == 200
    payload = response.json()
    assert payload["declared"] == coverage.matrix.model_dump(mode="json")
    status = {item["id"]: item for item in payload["components"]}
    assert status["gateway"]["status"] == "healthy"
    assert status["flow_detector"]["status"] == "failed"
    assert status["wallet_watcher"]["status"] == "unknown"
    assert status["wallet_watcher"]["freshness"] == "stale"
    assert status["main_alerts"]["status"] == "unknown"
    assert status["rpc_detector"]["status"] == "disabled"
    assert "fixture-boot" not in response.text and "sqlite3" not in response.text
    proxy.evidence.mark_unhealthy()
    assert client.get(path, headers=bearer(creds)).status_code == 200

    unavailable = Coverage(reporter, tmp_path / "absent.sqlite3").get()
    assert unavailable.live == "unavailable"
    assert all(row.status != "healthy" for row in unavailable.components)


def test_coverage_is_absent_with_feature_off(creds):
    proxy = Gateway(Settings("monitor", "http://127.0.0.1:9", ORIGIN, frozenset(), creds),
                    Evidence(RecordingLogger()))
    client = TestClient(proxy.app, base_url=ORIGIN)
    assert client.get(COVERAGE_ROUTE.path, headers=bearer(creds)).status_code == 404
