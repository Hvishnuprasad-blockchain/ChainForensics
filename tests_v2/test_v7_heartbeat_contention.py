"""Bounded retry behavior at the V7 heartbeat SQLite read boundary."""

import sqlite3
from contextlib import closing

import pytest

from cf_v2.health import components
from cf_v2.health.components import HeartbeatStore
from tests_v2.test_v7_health import heartbeat


def failure(code):
    error = sqlite3.OperationalError("fixture SQLite error")
    error.sqlite_errorcode = code
    return error


@pytest.mark.parametrize(
    ("first_code", "elapsed", "second_code", "expected_timeouts"),
    [
        (sqlite3.SQLITE_BUSY, .125, None, [.2, .075]),
        (sqlite3.SQLITE_BUSY_RECOVERY, .125, None, [.2, .075]),
        (sqlite3.SQLITE_BUSY, .125, sqlite3.SQLITE_BUSY, [.2, .075]),
        (sqlite3.SQLITE_BUSY, .201, None, [.2]),
        (sqlite3.SQLITE_LOCKED, .125, None, [.2]),
        (sqlite3.SQLITE_IOERR, .125, None, [.2]),
    ],
)
def test_latest_retries_only_busy_within_read_budget(
    tmp_path, monkeypatch, first_code, elapsed, second_code, expected_timeouts,
):
    store = HeartbeatStore(tmp_path / "beats.sqlite3")
    oldest = heartbeat(1)
    newest = heartbeat(2, instance="replacement", launched=2.)
    store.record(oldest)
    store.record(newest)
    connect = store.connect
    timeouts = []
    closed = []
    injected = [failure(first_code)]
    if second_code is not None:
        injected.append(failure(second_code))
    now = 0.

    class FaultedConnection:
        def __init__(self, error):
            self.error = error

        def execute(self, *_args):
            nonlocal now
            now = elapsed
            raise self.error

        def close(self):
            closed.append(self.error)

    def connection(*, timeout):
        assert closed == injected[:len(timeouts)]
        timeouts.append(timeout)
        if len(timeouts) <= len(injected):
            return FaultedConnection(injected[len(timeouts) - 1])
        return connect(timeout=timeout)

    monkeypatch.setattr(components, "monotonic", lambda: now)
    monkeypatch.setattr(store, "connect", connection)
    if len(expected_timeouts) == 2 and second_code is None:
        assert store.latest("boot") == {newest.component: newest}
    else:
        with pytest.raises(sqlite3.OperationalError) as caught:
            store.latest("boot")
        assert caught.value is injected[-1]
    assert timeouts == pytest.approx(expected_timeouts)
    assert closed == injected

    with closing(connect()) as db:
        assert db.execute("SELECT count(*) FROM heartbeat").fetchone() == (2,)
