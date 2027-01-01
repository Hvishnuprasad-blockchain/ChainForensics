import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from cf_v2.anchor_queue import (
    AnchorOperation, AnchorQueue, PermanentAnchorError, RetryableAnchorError, SignedAnchor,
)
from cf_v2.canonical import canonical_bytes, MAX_BYTES
from cf_v2.cli import main
from cf_v2.flags import HashAlgorithm
from cf_v2.hash_chain import ChainHead, GENESIS, SQLiteHashChain
from cf_v2.hash_provider import Digest, HashProvider
from cf_v2.ledger_client import BatchAnchor, EventAnchor, LedgerSnapshot, digest_ref
from cf_v2.merkle import MerkleTree
from cf_v2.migration import migrate_down, migrate_up
from cf_v2.reconcile import reconcile
from cf_v2.verification_request import VerificationService
from cf_v2.verify_api import router_for
from tests_v2.golden import DETECTION, SNAPSHOT

PROVIDER = HashProvider()
INCIDENT = {"id": "sample", "metrics": [1.25, None, "é"]}


class FakeTransport:
    identity = "31337:ledger:writer"

    def __init__(self):
        self.nonce = 17
        self.prepared = []
        self.published = []
        self.receipts = {}
        self.prepare_error = None
        self.publish_error = None
        self.receipt_status = True
        self.acknowledge = True

    def pending_nonce(self):
        return self.nonce

    def prepare(self, operation, nonce):
        if self.prepare_error:
            raise self.prepare_error
        self.prepared.append((operation, nonce))
        return SignedAnchor(operation.digest.to_bytes(), nonce.to_bytes(32, "big"))

    def publish(self, transaction):
        self.published.append(transaction)
        if self.acknowledge:
            self.receipts[transaction.transaction_hash] = self.receipt_status
        if self.publish_error:
            raise self.publish_error

    def outcome(self, transaction, operation):
        return self.receipts.get(transaction.transaction_hash)


class Reader:
    def __init__(self, snapshot):
        self.value = snapshot

    def snapshot(self):
        if self.value is None:
            raise RetryableAnchorError("offline")
        return self.value


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "evidence with spaces.db"
    migrate_up(path, PROVIDER)
    return path


def operation(index=1, previous=None):
    return AnchorOperation("event", PROVIDER.evidence({"id": index})[0], previous)


def test_migration_preserves_v1_schema_records_and_legacy_fixture(tmp_path):
    path = tmp_path / "legacy.db"
    digest = json.loads(SNAPSHOT.read_text(encoding="utf-8"))["detection"]["body"]["incident"]["event_hash"]
    from chainforensics.database.models import Incident, PreventedAttack
    from sqlalchemy import create_engine

    engine = create_engine(f"sqlite:///{path.as_posix()}")
    Incident.metadata.create_all(engine)
    assert PreventedAttack.__table__.name in Incident.metadata.tables
    engine.dispose()

    def v1_state():
        with closing(sqlite3.connect(path)) as db:
            return (
                db.execute("SELECT name, sql FROM sqlite_schema WHERE name NOT LIKE 'v2_%' "
                           "AND tbl_name NOT LIKE 'v2_%' ORDER BY name").fetchall(),
                db.execute("SELECT flow_id, event_hash FROM incidents").fetchall(),
            )

    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "INSERT INTO incidents(flow_id, event_timestamp, source_ip, source_port, destination_ip, "
            "destination_port, attack_type, confidence, raw_features_json, event_hash, detection_status, "
            "recovery_status, recovery_verified, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, 'detected', 'pending', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
            (DETECTION["flow_id"], DETECTION["timestamp"], DETECTION["source"]["ip"], DETECTION["source"]["port"],
             DETECTION["destination"]["ip"], DETECTION["destination"]["port"], DETECTION["attack_type"],
             DETECTION["confidence"], digest),
        )
    original = v1_state()
    for hook in (migrate_up, migrate_up):
        hook(path, PROVIDER)
        assert v1_state() == original
    store = SQLiteHashChain(path, PROVIDER)
    store.append(INCIDENT, expected_head=GENESIS)
    migrate_down(path)
    migrate_down(path)
    assert v1_state() == original
    raw = json.dumps({"incident": DETECTION, "proof": {"kind": "legacy", "digest": digest}}).encode()
    assert VerificationService().verify(raw)[0].valid


def test_fifo_nonce_retry_and_resumed_acknowledgement(database, caplog):
    transport = FakeTransport()
    waits = []
    queue = AnchorQueue(database, transport, sleeper=waits.append)
    first = operation()
    second = operation(2, first.digest)
    first_id = queue.enqueue(first)
    assert queue.enqueue(first) == first_id
    second_id = queue.enqueue(second)
    with pytest.raises(ValueError, match="different metadata"):
        queue.enqueue(replace(first, previous=first.digest))
    transport.publish_error = RetryableAnchorError("connection dropped after broadcast")
    assert queue.run_one() == first_id
    assert waits == [0.25] and "retry 1" in caplog.text
    transport.publish_error = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        queue.run_one()
    assert queue.state(second_id) == "pending"
    transport.publish_error = None
    restarted = AnchorQueue(database, transport)
    assert restarted.run_one() == second_id
    assert restarted.run_one() is None
    assert restarted.state(first_id) == restarted.state(second_id) == "confirmed"
    assert [nonce for _, nonce in transport.prepared] == [17, 18]
    assert len(transport.published) == 2


def test_unacknowledged_transaction_reuses_identical_bytes_and_serializes_writers(database):
    transport = FakeTransport()
    queue = AnchorQueue(database, transport, retries=1, sleeper=lambda _: None)
    item = queue.enqueue(operation())
    transport.acknowledge = False
    with pytest.raises(RetryableAnchorError):
        queue.run_one()
    assert queue.state(item) == "pending"
    assert len(set(transport.published)) == 1
    transport.acknowledge = True
    other = AnchorQueue(database, transport)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = tuple(executor.map(lambda worker: worker.run_one(), (queue, other)))
    assert item in results
    assert queue.state(item) == "confirmed"
    assert len(transport.prepared) == len(set(transport.published)) == 1
    transport.identity = "another signer"
    with pytest.raises(ValueError, match="different ledger"):
        AnchorQueue(database, transport)


@pytest.mark.parametrize("failure", ["preflight", "receipt"])
def test_permanent_failure_blocks_later_items(database, failure):
    transport = FakeTransport()
    if failure == "preflight":
        transport.prepare_error = PermanentAnchorError("contract revert")
    else:
        transport.receipt_status = False
    queue = AnchorQueue(database, transport)
    item = queue.enqueue(operation())
    later = queue.enqueue(operation(2))
    with pytest.raises(PermanentAnchorError):
        queue.run_one()
    assert queue.state(item) == "failed"
    with pytest.raises(PermanentAnchorError, match="halted"):
        queue.run_one()
    assert queue.state(later) == "queued"


def test_queue_rejects_invalid_policy_and_unknown_items(database):
    with pytest.raises(ValueError):
        AnchorQueue(database, FakeTransport(), retries=-1)
    with pytest.raises(ValueError):
        AnchorOperation("batch", operation().digest, None, False)
    with pytest.raises(ValueError):
        operation(previous=Digest(HashAlgorithm.SHA256, "a" * 64))
    with pytest.raises(ValueError, match="Unknown queue"):
        AnchorQueue(database, FakeTransport()).state(10)


def merkle_request(kind="merkle"):
    leaves = [canonical_bytes({"id": 0}), canonical_bytes(INCIDENT), canonical_bytes({"id": 2})]
    tree = MerkleTree(leaves, PROVIDER)
    path = tree.proof(1).to_dict()
    if kind == "anchored_merkle":
        proof = {"kind": kind, "batch": 1, "event_position": 2, "path": path}
    else:
        proof = {"kind": kind, "root": {"algorithm": "sha512", "digest": tree.root.hex},
                 "index": 1, "leaf_count": 3, "path": path}
    return {"incident": INCIDENT, "proof": proof}, tree


def test_http_public_verifier_valid_invalid_and_legacy():
    body, _ = merkle_request()
    app = FastAPI()
    app.include_router(router_for(VerificationService()))
    client = TestClient(app)
    response = client.post("/v2/verify", json=body)
    assert response.status_code == 200
    assert response.headers["x-correlation-id"]
    assert response.json() == {"valid": True, "algorithm": "sha512", "reason": "verified", "reference": "caller_supplied"}
    assert not client.post("/v2/verify", json=body | {"incident": {"id": 9}}).json()["valid"]
    primary, _ = PROVIDER.evidence(INCIDENT)
    detached = {"kind": "digest", "primary": {"algorithm": primary.algorithm, "digest": primary.hex}}
    assert client.post("/v2/verify", json={"incident": INCIDENT, "proof": detached}).json()["valid"]
    legacy = json.loads(SNAPSHOT.read_text(encoding="utf-8"))["detection"]["body"]["incident"]["event_hash"]
    result = client.post("/v2/verify", json={"incident": DETECTION, "proof": {"kind": "legacy", "digest": legacy}})
    assert result.json()["valid"] and result.json()["algorithm"] == "legacy_sha256"


@pytest.mark.parametrize("raw", [
    b"not-json", b'{"incident":{},"incident":{},"proof":{}}', b'{"incident":[],"proof":{}}',
    b'{"incident":{},"proof":[]}', b'{"incident":{},"proof":{"kind":"legacy","digest":"bad"}}',
    b'{"incident":{},"proof":{"kind":"digest","primary":{"algorithm":"unknown","digest":"bad"}}}',
    b'{"incident":{},"proof":{"kind":"digest","primary":{"algorithm":"sha512","digest":"0"}}}',
    b'{"incident":{},"proof":{"kind":"unrecognized"}}',
])
def test_http_malformed_payload_is_clean_4xx(raw):
    app = FastAPI()
    app.include_router(router_for(VerificationService()))
    response = TestClient(app).post("/v2/verify", content=raw)
    assert response.status_code == 422
    assert response.json() == {"valid": False, "reason": "malformed_request"}


def test_http_checks_proof_bounds_and_confirmed_anchor():
    body, tree = merkle_request("anchored_merkle")
    view = LedgerSnapshot(GENESIS, (tree.root, 1, 3), (), (BatchAnchor(1, 1, 3, 3, tree.root, None),))
    reader = Reader(view)
    app = FastAPI()
    app.include_router(router_for(VerificationService(reader=reader)))
    client = TestClient(app)
    assert client.post("/v2/verify", json=body).json()["reference"] == "ledger"
    assert client.post("/v2/verify", json=body).json()["valid"]
    proof = body["proof"]
    assert client.post("/v2/verify", json=body | {"proof": proof | {"event_position": 3}}).json()["valid"] is False
    assert client.post("/v2/verify", json=body | {"proof": proof | {"batch": 2}}).json()["reason"] == "anchor_unavailable"
    assert client.post("/v2/verify", json=body | {"proof": proof | {"event_position": True}}).status_code == 422
    bad_path = proof["path"] | {"siblings": ["0" * 128] * 65}
    assert client.post("/v2/verify", json=body | {"proof": proof | {"path": bad_path}}).status_code == 422
    assert client.post("/v2/verify", content=b" " * (MAX_BYTES + 1)).status_code == 413
    reader.value = None
    assert client.post("/v2/verify", json=body).status_code == 503


def test_cli_verify_and_migration(tmp_path, capsys):
    request = tmp_path / "proof.json"
    body, _ = merkle_request()
    request.write_text(json.dumps(body), encoding="utf-8")
    assert main(["verify", str(request)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"]
    request.write_text(json.dumps(body | {"incident": {"id": 9}}), encoding="utf-8")
    assert main(["verify", str(request)]) == 1
    request.write_text("invalid", encoding="utf-8")
    assert main(["verify", str(request)]) == 2
    path = tmp_path / "cli.db"
    assert main(["migrate-up", str(path)]) == 0
    assert main(["migrate-down", str(path), "--confirm-v2-data-loss"]) == 0


def anchored_records(database):
    store = SQLiteHashChain(database, PROVIDER)
    head = GENESIS
    records = []
    for position in range(3):
        entry = store.append({"id": position}, expected_head=head)
        head = ChainHead(entry.position, entry.digest)
        records.append(entry)
    root = MerkleTree([item.evidence for item in records], PROVIDER).root
    view = LedgerSnapshot(
        head, (root, 1, 3), tuple(EventAnchor(item.position, item.digest, item.prev_hash) for item in records),
        (BatchAnchor(1, 1, 3, 3, root, None),),
    )
    return store, head, view


@pytest.mark.parametrize(("mutation", "code"), [
    ("UPDATE v2_chain_events SET evidence=X'7b7d' WHERE position=2", "record_altered"),
    ("DELETE FROM v2_chain_events WHERE position=2", "record_missing"),
    ("UPDATE v2_chain_events SET position=4 WHERE position=2", "record_reordered"),
    ("INSERT INTO v2_chain_events SELECT 4,evidence,prev_hash,digest,secondary_digest "
     "FROM v2_chain_events WHERE position=2", "record_reordered"),
    ("UPDATE v2_chain_head SET digest=printf('%0128d',0)", "chain_head_mismatch"),
])
def test_reconciler_detects_tampering_without_writing(database, mutation, code):
    _, _, view = anchored_records(database)
    assert reconcile(database, PROVIDER, Reader(view)) == ()
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(mutation)
    before = database.read_bytes()
    findings = reconcile(database, PROVIDER, Reader(view))
    assert any(result.status == "violation" and result.code == code for result in findings)
    if code == "record_altered":
        assert any(result.code == "batch_root_mismatch" for result in findings)
    assert database.read_bytes() == before


def test_reconciler_distinguishes_pending_and_unavailable(database):
    store, head, view = anchored_records(database)
    store.append({"id": "pending"}, expected_head=head)
    assert [(item.status, item.code) for item in reconcile(database, PROVIDER, Reader(view))] == [
        ("pending", "event_unanchored"),
    ]
    assert reconcile(database, PROVIDER, Reader(None))[0].status == "unavailable"
    assert "event_anchors_missing" in {item.code for item in reconcile(database, PROVIDER, Reader(replace(view, events=())))}
    assert "batch_anchor_head_mismatch" in {
        item.code for item in reconcile(database, PROVIDER, Reader(replace(view, batches=())))
    }
    assert digest_ref(None) == (0, bytes(32), bytes(32))


def test_reconciler_detects_an_inserted_record_inside_a_confirmed_window(database, tmp_path):
    _, _, view = anchored_records(database)
    other = SQLiteHashChain(tmp_path / "alternative.db", PROVIDER)
    other.initialize()
    first = other.append({"id": 0}, expected_head=GENESIS)
    inserted = other.append({"id": "inserted"}, expected_head=ChainHead(1, first.digest))
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE v2_chain_events SET position=position+10 WHERE position>=2")
        db.execute("UPDATE v2_chain_events SET position=position-9 WHERE position>=12")
        db.execute("INSERT INTO v2_chain_events VALUES (2, ?, ?, ?, NULL)",
                   (inserted.evidence, inserted.prev_hash.hex, inserted.digest.hex))
    findings = {(finding.code, finding.position) for finding in reconcile(database, PROVIDER, Reader(view))}
    assert ("record_inserted_or_replaced", 2) in findings
    assert ("record_reordered", 3) in findings
    assert ("batch_root_mismatch", 1) in findings
