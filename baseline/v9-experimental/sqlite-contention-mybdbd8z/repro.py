"""Bounded reproduction on a fresh HeartbeatStore WAL database."""
import multiprocessing as mp
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from cf_v2.health.components import Heartbeat, HeartbeatStore


def writer(path, start, identity, outcomes):
    store = HeartbeatStore(path, create=False)
    store.path = Path(path).as_uri() + '?mode=rw'
    start.wait(timeout=5)
    busy = []
    for index in range(160):
        now = monotonic()
        beat = Heartbeat(component='gateway', instance=str(identity), boot='probe', launched=1,
                         monotonic=now, observed=datetime.now(timezone.utc), status='healthy', work='idle')
        try:
            store.record(beat)
        except sqlite3.OperationalError as error:
            busy.append((index, error.sqlite_errorname, str(error)))
    outcomes.put((identity, busy))


def main():
    print(f'SQLite {sqlite3.sqlite_version}', flush=True)
    ctx = mp.get_context('spawn')
    with TemporaryDirectory(prefix='v7-heartbeat-repro-') as directory:
        path = Path(directory) / 'beats.sqlite3'
        store = HeartbeatStore(path)
        with closing(store.connect()) as writer_db:
            writer_db.execute('BEGIN IMMEDIATE')
            assert store.latest('probe') == {}
            print('Ordinary WAL writer reservation allowed a concurrent snapshot read.', flush=True)
        ready, outcomes = ctx.Barrier(5), ctx.Queue()
        workers = [ctx.Process(target=writer, args=(path, ready, index, outcomes)) for index in range(4)]
        try:
            for worker in workers:
                worker.start()
            ready.wait(timeout=5)
            busy = []
            for index in range(640):
                try:
                    store.latest('probe')
                except sqlite3.OperationalError as error:
                    busy.append((index, error.sqlite_errorname, str(error)))
            for worker in workers:
                worker.join(5)
                assert worker.exitcode == 0, worker.exitcode
            print('Reader busy count:', len(busy), 'first:', busy[:5])
            print('Writer busy counts:', [(identity, len(errors)) for identity, errors in
                                          (outcomes.get(timeout=2) for _ in workers)])
            print('Final committed heartbeat components:', sorted(store.latest('probe')))
        finally:
            for worker in workers:
                if worker.is_alive():
                    worker.terminate()
                    worker.join(2)


if __name__ == '__main__':
    main()

