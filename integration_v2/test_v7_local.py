"""V7 qualification with a real local ledger and independently killed workers."""

import asyncio
import json
import multiprocessing
import os
import signal
import sqlite3
import threading
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Empty
from time import monotonic, sleep
from types import SimpleNamespace

import httpx
import pytest

from cf_v2.correlation import Correlation, CorrelationConfig
from cf_v2.flags import Flags, Switch
from cf_v2.gateway.evidence import Evidence
from cf_v2.hash_chain import SQLiteHashChain
from cf_v2.hash_provider import HashProvider
from cf_v2.health.components import Deployment, HeartbeatStore, Reporter, Sample, local_boot
from cf_v2.health.sentinel import Sentinel, SentinelImporter
from cf_v2.ledger_client import Web3AnchorTransport
from cf_v2.live_service import LiveService
from cf_v2.logging_strategy import EvidenceLogger, Synchronous
from cf_v2.migration import migrate_up
from integration_v2.test_local_ledger import deploy_writer, local_node
from tests_v2.test_v7_correlation import NOW, append, events, seed_links


def observed(predicate, deadline):
    while monotonic() < deadline:
        result = predicate()
        if result:
            return result
        sleep(.02)
    raise TimeoutError("The fixture did not reach the expected checkpoint")


@contextmanager
def local_sink(receipts):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length < 65536 or self.path != "/notify":
                self.send_error(400)
                return
            raw = json.loads(self.rfile.read(length))
            receipts.put((monotonic(), raw))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/notify"
        finally:
            server.shutdown()
            thread.join(5)


def standalone_sentinel(heartbeat, state, profile, endpoint, stop):
    async def serve():
        sentinel = Sentinel(HeartbeatStore(heartbeat, create=False), state, profile)
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=1.) as client:
            async def send(raw):
                response = await client.post(endpoint, content=raw, headers={"content-type": "application/json"})
                response.raise_for_status()

            tasks = [asyncio.create_task(sentinel.evaluate_loop()),
                     asyncio.create_task(sentinel.delivery_loop(send))]
            try:
                while not stop.is_set():
                    await asyncio.sleep(.05)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
    asyncio.run(serve())


def worker(heartbeat, profile, component, job, probe):
    asyncio.run(Reporter(HeartbeatStore(heartbeat), profile).track(component, job, probe))


def assert_alert(receipts, name, transition, deadline):
    while monotonic() < deadline:
        try:
            stamp, alert = receipts.get(timeout=.1)
        except Empty:
            continue
        if alert["component"] == name and alert["transition"] == transition:
            return stamp, alert
    raise AssertionError(f"No independent {transition} notification for {name}")


@pytest.mark.parametrize("component", ["main_alerts", "anchoring_writer"])
@pytest.mark.parametrize("trial", range(3))
def test_real_worker_kill_recovery_and_independent_notification(tmp_path, component, trial):
    from tests_v2.test_v7_correlation import build

    _, logger, _ = build(tmp_path)
    evidence = Evidence(logger)
    service = LiveService(Flags(alerts=Switch.ON), {"CF_V5_ALERT_DB": str(tmp_path / "alerts.sqlite3")}, evidence)
    profile = Deployment(enabled=frozenset({component}))
    heartbeat = tmp_path / "beat.sqlite3"
    state = tmp_path / "sentinel.sqlite3"
    store = HeartbeatStore(heartbeat)
    ctx = multiprocessing.get_context("fork")
    stop, receipts = ctx.Event(), ctx.Queue()
    if component == "main_alerts":
        job, probe = service.persist, service.main_probe
    else:
        job = evidence.anchor

        def probe():
            status = evidence.anchor_status
            return Sample(work="idle", status="healthy" if status is not None else "starting",
                          checkpoint=str(status[0]) if status else None)

    def launch():
        child = ctx.Process(target=worker, args=(heartbeat, profile, component, job, probe))
        child.start()
        return child

    with local_sink(receipts) as endpoint:
        sentinel = ctx.Process(target=standalone_sentinel, args=(heartbeat, state, profile, endpoint, stop))
        sentinel.start()
        child = launch()
        try:
            def current():
                item = store.latest(local_boot()).get(component)
                return item if item and item.status == "healthy" else None

            ready = observed(current, monotonic() + 10)
            # Kill immediately after a new heartbeat, so the test exercises the full stale interval.
            observed(lambda: current() and current().monotonic > ready.monotonic, monotonic() + 5)
            if component == "anchoring_writer":
                logger.accept("pending-before-writer-kill", {"fixture": "durable backlog"})
            killed = monotonic()
            child.kill()
            child.join(3)
            assert child.exitcode == -signal.SIGKILL
            ack, episode = assert_alert(receipts, component, "open", killed + 12)
            assert elapsed_ms(ack, killed) <= 12000
            assert sentinel.is_alive()
            child = launch()

            def new_instance():
                beat = current()
                return beat and beat.instance != ready.instance

            observed(new_instance, monotonic() + 8)
            _, recovered = assert_alert(receipts, component, "recovered", monotonic() + 9)
            assert recovered["episode"] == episode["episode"]
            record = {"component": component, "trial": trial, "endpoint": "loopback_ack",
                      "kill_monotonic": killed, "detected_monotonic": episode["detected_monotonic"],
                      "ack_monotonic": ack, "latency_ms": elapsed_ms(ack, killed), "recovered": True}
            receipt_root = os.getenv("CF_V7_FAILURE_RECEIPTS")
            if receipt_root:
                from pathlib import Path

                target = Path(receipt_root) / f"{component}-{trial}.json"
                with target.open("x", encoding="utf-8") as stream:
                    json.dump(record, stream, sort_keys=True)
                    stream.write("\n")
        finally:
            if child.is_alive():
                child.terminate()
            child.join(5)
            stop.set()
            sentinel.join(5)
            if sentinel.is_alive():
                sentinel.kill()
                sentinel.join(5)


def elapsed_ms(end, start):
    return (end - start) * 1000


def test_real_anchor_verifies_campaign_and_sentinel_history(local_node, tmp_path):
    web3, artifact = local_node
    reader, signer = deploy_writer(web3, artifact)
    provider = HashProvider()
    source = tmp_path / "local-evidence.sqlite3"
    migrate_up(source, provider)
    logger = EvidenceLogger(source, provider, Web3AnchorTransport(reader, signer.key), Synchronous(),
                            clock_ns=lambda: int(NOW.timestamp() + 5) * 10**9)
    live = LiveService(Flags(alerts=Switch.ON), {"CF_V5_ALERT_DB": str(tmp_path / "alerts.sqlite3")},
                       SimpleNamespace(logger=logger))
    sequence = events("chain")
    links = seed_links(logger, "chain", sequence)
    engine = Correlation(tmp_path / "campaign.sqlite3", source,
                         CorrelationConfig(issuers=frozenset({"fixture-authority"}), attestations=frozenset(links)))
    append(logger, sequence)
    engine.step(NOW)
    engine.publish(logger, live.store)
    engine.publish(logger, live.store)
    thread, = live.store.snapshot()
    assert thread.campaign_status == "complete"
    health = tmp_path / "beats.sqlite3"
    spool = tmp_path / "sentinel.sqlite3"
    sentinel = Sentinel(HeartbeatStore(health, create=False), spool, Deployment(enabled=frozenset({"main_alerts"})))
    sentinel.sweep()
    SentinelImporter(spool, logger).step()
    logger.run_ready()
    pinned = reader.snapshot().head
    assert pinned.digest.algorithm == "sha512"
    assert SQLiteHashChain(source, provider).verify(pinned)
    assert all(item.state == "confirmed" for item in logger.commitments())

    alterations = (
        "UPDATE v2_chain_events SET evidence=x'7b7d' WHERE position=2",
        "DELETE FROM v2_chain_events WHERE position=2",
        """INSERT INTO v2_chain_events SELECT position+100,evidence,prev_hash,digest,secondary_digest
           FROM v2_chain_events WHERE position=2""",
        """UPDATE v2_chain_events SET position=CASE position WHEN 2 THEN 100 WHEN 3 THEN 2 END
           WHERE position IN (2,3)""",
        "UPDATE v2_chain_events SET prev_hash='0' WHERE position=2",
        "UPDATE v2_chain_head SET algorithm='unsupported'",
        "UPDATE v2_chain_events SET digest='0' WHERE position=2",
    )
    for index, sql in enumerate(alterations):
        replica = tmp_path / f"replica-{index}.sqlite3"
        with closing(sqlite3.connect(source)) as origin, closing(sqlite3.connect(replica)) as target:
            origin.backup(target)
            target.execute(sql)
            target.commit()
        assert not SQLiteHashChain(replica, provider).verify(pinned)
    truncated = tmp_path / "tail.sqlite3"
    with closing(sqlite3.connect(source)) as origin, closing(sqlite3.connect(truncated)) as target:
        origin.backup(target)
        target.execute("DELETE FROM v2_chain_events WHERE position=?", (pinned.position,))
        target.commit()
    assert not SQLiteHashChain(truncated, provider).verify(pinned)
