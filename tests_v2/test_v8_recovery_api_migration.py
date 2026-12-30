import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from cf_v2.gateway.app import Gateway, Settings
from cf_v2.gateway.evidence import Evidence
from cf_v2.flags import Flags, MonitorMode, Switch
from cf_v2.hash_provider import HashProvider
from cf_v2.recovery_api import RecoveryView
from cf_v2.recovery_migration import copy_recovery_store
from cf_v2.recovery_outbox import ConfirmationOutbox
from cf_v2.recovery_verifier import EnhancedRecoveryVerifier
from tests_v2.test_gateway import ORIGIN, RecordingLogger, bearer, creds
from tests_v2.test_v8_recovery_evidence import SCOPE, action, authority
from tests_v2.test_v8_recovery_outbox import setup, state, tick
from tests_v2.test_v8_recovery_verifier import finish


def test_additive_migrate_snapshot_restore_reapply_and_hold(tmp_path):
    verifier, clock, chain, _ = setup(tmp_path, bind=False)
    admission = action()
    ident = verifier.admit(admission)
    finish(verifier, clock, admission)
    old = verifier.get(ident)
    # Emulate an accepted Slice 2 database without the Slice 3 objects.
    with verifier._write() as db:
        for kind in ("trigger", "index", "table"):
            for name, in db.execute("SELECT name FROM sqlite_schema WHERE type=? AND name LIKE 'v8_confirmation_%' "
                                    "ORDER BY rowid DESC", (kind,)).fetchall():
                db.execute(f"DROP {kind} IF EXISTS {name}")
    migrated = EnhancedRecoveryVerifier(verifier.path, HashProvider(), authority(), clock_ms=clock)
    active = ConfirmationOutbox(migrated, chain, enabled=True)
    assert migrated.get(ident) == old
    assert state(migrated, ident)["status"] == "queued"
    assert active.set_mode("normal") and active.step()
    backup = copy_recovery_store(migrated.path, tmp_path / "backup.sqlite3")
    restored = copy_recovery_store(backup, tmp_path / "restore.sqlite3", restore=True)
    with pytest.raises(FileExistsError):
        copy_recovery_store(backup, restored, restore=True)
    recovered = EnhancedRecoveryVerifier(restored, HashProvider(), authority(), clock_ms=clock)
    reader = ConfirmationOutbox(recovered, chain, enabled=True)
    assert recovered.get(ident) == old
    assert tick(reader, clock) and state(recovered, ident)["reason"] == "security_hold" and not chain.sent
    with closing(sqlite3.connect(backup)) as db:
        assert db.execute("SELECT mode FROM v8_confirmation_config").fetchone()[0] == "normal"
        assert db.execute("SELECT COUNT(*) FROM v8_confirmation_transaction").fetchone()[0] == 1
    reader.set_mode("drain")
    assert tick(reader, clock) and len(chain.sent) == 1


def test_backup_refuses_other_application_and_in_place_copy(tmp_path):
    unrelated = tmp_path / "other.sqlite3"
    with closing(sqlite3.connect(unrelated)) as db, db:
        db.execute("CREATE TABLE unrelated(value TEXT)")
    with pytest.raises(ValueError, match="not a recovery store"):
        copy_recovery_store(unrelated, tmp_path / "backup.sqlite3")
    assert not (tmp_path / "backup.sqlite3").exists()
    with pytest.raises(ValueError, match="new SQLite destination"):
        copy_recovery_store(unrelated, unrelated)


def test_gateway_scope_auth_default_off_and_safe_references(tmp_path, creds):
    verifier, clock, chain, outbox = setup(tmp_path)
    admission = action()
    ident = verifier.admit(admission)
    finish(verifier, clock, admission)
    outbox.step()
    tick(outbox, clock)
    tick(outbox, clock)
    settings = Settings("monitor", "http://127.0.0.1:9", ORIGIN, frozenset(), creds)
    off = TestClient(Gateway(settings, Evidence(RecordingLogger())).app, base_url=ORIGIN)
    path = "/api/v2/incidents/incident/recovery"
    assert off.get(path).status_code == 404
    allowed = bearer(creds, ("operate",))
    for scope, status in (("isolated-unrelated-scope", 404), (SCOPE, 200)):
        view = RecoveryView(verifier.path, scope)
        client = TestClient(Gateway(settings, Evidence(RecordingLogger()), recovery=view).app, base_url=ORIGIN)
        assert client.get(path).status_code == 401
        assert client.get(path, headers=bearer(creds, ("read",))).status_code == 403
        assert client.get(path + "?scope=override", headers=allowed).status_code == 422
        response = client.get(path, headers=allowed)
        assert response.status_code == status
        if status == 200:
            payload, = response.json()["attempts"]
            assert payload["attempt_id"] == ident and payload["recovery_outcome"] == "fully_recovered"
            assert [check["status"] for check in payload["checks"]] == ["pass"] * 3
            assert payload["confirmation"]["status"] == "included"
            assert payload["confirmation"]["receipt"]["tx"] == chain.sent[0].hash
            assert response.headers["cache-control"] == "no-store"
            assert all(text not in response.text for text in ("signature", "fixture bytes", "fixture-subject", "fixture-policy"))


def test_launcher_requires_explicit_scope_and_flag(tmp_path, monkeypatch, creds):
    from cf_v2.gateway import launch

    verifier, _, _, _ = setup(tmp_path)
    tls = tmp_path / "test-tls"
    tls.touch()
    environment = {"CF_GATEWAY_PUBLIC_ORIGIN": ORIGIN, "CF_GATEWAY_PORT": "443", "CF_GATEWAY_TLS_KEY": str(tls),
                   "CF_GATEWAY_TLS_CERT": str(tls), "CF_V8_RECOVERY_DB": str(verifier.path), "CF_V8_RECOVERY_SCOPE": SCOPE}
    monkeypatch.setattr(launch.os, "environ", environment)
    monkeypatch.setattr(launch.Credentials, "from_environment", lambda: creds)
    monkeypatch.setattr(launch, "configured_evidence", lambda *_: Evidence(RecordingLogger()))
    captured = {}
    monkeypatch.setattr(launch.subprocess, "Popen", lambda _, env: captured.update(env=env) or SimpleNamespace(poll=lambda: 0))
    monkeypatch.setattr(launch.uvicorn, "run", lambda app, **_: captured.update(app=app))
    launch.run(Flags(gateway=MonitorMode.MONITOR, multicheck_verify=Switch.ON))
    assert "CF_V8_RECOVERY_DB" not in captured["env"]
    assert TestClient(captured["app"], base_url=ORIGIN).get("/api/v2/incidents/incident/recovery").status_code == 401
    del environment["CF_V8_RECOVERY_SCOPE"]
    with pytest.raises(KeyError):
        launch.run(Flags(gateway=MonitorMode.MONITOR, multicheck_verify=Switch.ON))
