import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from decimal import Decimal
from threading import Barrier

import pytest

from cf_v2 import hash_provider
from cf_v2.canonical import CanonicalizationError, canonical_bytes, parse_json
from cf_v2.flags import HashAlgorithm, load_flags
from cf_v2.hash_chain import GENESIS, ChainConflict, ChainHead, SQLiteHashChain
from cf_v2.hash_provider import ALGORITHM_IDS, Digest, HashProvider, PayloadType, UnsupportedAlgorithm
from cf_v2.merkle import MerkleProof, MerkleTree, verify_proof
from cf_v2.verification import EvidenceVerifier
from tests_v2.golden import DETECTION, SNAPSHOT
from tests_v2.integrity import ROOT

VECTORS = json.loads((ROOT / "docs_v2/v2-cryptographic-vectors.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("row", VECTORS["algorithms"], ids=lambda row: row["name"])
def test_known_answer_vectors(row):
    algorithm = HashAlgorithm(row["name"])
    try:
        provider = HashProvider(algorithm)
    except UnsupportedAlgorithm as error:
        if algorithm == HashAlgorithm.SHA512_256:
            pytest.skip(str(error))
        raise
    # Empty-input primitive vectors distinguish Keccak padding from standardized SHA3 padding.
    assert provider._raw_digest(b"", algorithm).hex() == row["raw_empty_digest"]
    assert ALGORITHM_IDS[algorithm] == row["id"]
    value = parse_json(VECTORS["input_json"].encode("utf-8"))
    assert canonical_bytes(value).hex() == VECTORS["canonical_utf8_hex"]
    digest, secondary = provider.evidence(value)
    assert digest == Digest(algorithm, row["framed_digest"])
    assert len(digest.hex) == (128 if algorithm == HashAlgorithm.SHA512 else 64)
    assert secondary is None


def test_domain_separation_binds_version_algorithm_and_payload(monkeypatch):
    provider = HashProvider()
    payload = b"null"
    original = provider.digest(payload, PayloadType.EVIDENCE)
    assert original != provider.digest(payload, PayloadType.CHAIN_EVENT)
    monkeypatch.setitem(ALGORITHM_IDS, HashAlgorithm.SHA512, 6)
    assert original != provider.digest(payload, PayloadType.EVIDENCE)
    monkeypatch.setitem(ALGORITHM_IDS, HashAlgorithm.SHA512, 1)
    monkeypatch.setattr(hash_provider, "VERSION", 2)
    assert original != provider.digest(payload, PayloadType.EVIDENCE)


def test_unsupported_runtime_algorithm_is_explicit(monkeypatch):
    def unavailable(*args):
        raise ValueError("unavailable")

    monkeypatch.setattr(hash_provider.hashlib, "new", unavailable)
    with pytest.raises(UnsupportedAlgorithm, match="sha512_256 is unavailable"):
        HashProvider(HashAlgorithm.SHA512_256)
    with pytest.raises(UnsupportedAlgorithm, match="Unknown"):
        HashProvider("unknown")


@pytest.mark.parametrize("digest", ["A" * 128, "0" * 64, "z" * 128, "0" * 129, None])
def test_malformed_digests_rejected(digest):
    with pytest.raises(ValueError, match="digest encoding"):
        Digest(HashAlgorithm.SHA512, digest)


def test_dual_hash_policy_and_unexpected_algorithm():
    evidence = {"incident": "incident-test"}
    dual = HashProvider.from_flags(load_flags({"V2_DUAL_HASH": "on"}))
    primary, secondary = dual.evidence(evidence)
    verifier = EvidenceVerifier(dual)
    assert verifier.verify_digest(evidence, primary, secondary).valid
    assert primary == HashProvider().evidence(evidence)[0]
    assert secondary == HashProvider(HashAlgorithm.SHA256).evidence(evidence)[0]
    assert not verifier.verify_digest(evidence, primary).valid
    assert not verifier.verify_digest(evidence, primary, Digest(HashAlgorithm.SHA3_256, secondary.hex)).valid
    assert not verifier.verify_digest(evidence, primary, Digest(HashAlgorithm.SHA256, "0" * 64)).valid
    assert not verifier.verify_digest(evidence, Digest(HashAlgorithm.SHA512, "0" * 128), secondary).valid
    assert verifier.verify_digest(evidence, secondary).reason == "algorithm_mismatch"
    assert not EvidenceVerifier().verify_digest(evidence, primary, secondary).valid
    assert verifier.verify_digest(b"invalid", primary, secondary).reason == "invalid_evidence"
    with pytest.raises(ValueError, match="SHA-512 primary"):
        HashProvider(HashAlgorithm.SHA256, dual_hash=True)


@pytest.mark.parametrize(("value", "expected"), [
    (1, b"1"), (1.0, b"1"), (-0.0, b"0"), (Decimal("-0"), b"0"),
    (Decimal("0.000001"), b"0.000001"), (Decimal("0.0000001"), b"1e-7"),
    (Decimal("1e20"), b"100000000000000000000"), (Decimal("1e21"), b"1e21"),
    (Decimal("9007199254740993.01"), b"9007199254740993.01"),
    ({"x": None}, b'{"x":null}'), ({}, b"{}"), ([2, 1], b"[2,1]"),
    ({"\U00010000": 2, "\ue000": 1}, '{"\ue000":1,"\U00010000":2}'.encode()),
    ('"\\\b\f\n\r\t\x00', b'"\\"\\\\\\b\\f\\n\\r\\t\\u0000"'),
])
def test_canonical_value_profile(value, expected):
    assert canonical_bytes(value) == expected
    assert canonical_bytes(parse_json(expected)) == expected


@pytest.mark.parametrize("value", [
    float("nan"), float("inf"), Decimal("-Infinity"), Decimal("1e1001"),
    Decimal("0." + "1" * 257), {1: "non-string key"}, (1, 2), b"bytes", "\ud800",
])
def test_noncanonical_values_fail(value):
    with pytest.raises(CanonicalizationError):
        canonical_bytes(value)


@pytest.mark.parametrize("payload", [
    b'{"x":1,"\\u0078":2}', b'{"nested":{"a":1,"a":2}}', b"NaN", b"Infinity", b"01",
    b'"\xff"', b'"\\ud800"', b"[" * 66 + b"0" + b"]" * 66,
    b" " * 1_048_577, b'\xef\xbb\xbf{}', b'{"x":1} extra',
])
def test_strict_json_rejects_ambiguous_input(payload):
    with pytest.raises(CanonicalizationError):
        parse_json(payload)


def test_unicode_is_preserved_and_json_decimals_are_exact():
    assert canonical_bytes("é") != canonical_bytes("e\u0301")
    assert canonical_bytes(parse_json(b"9007199254740993.01")) == b"9007199254740993.01"
    assert canonical_bytes(parse_json(b'"\\ud800\\udc00"')) == '"\U00010000"'.encode()


def test_verifies_genuine_frozen_detection_record():
    captured = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    recorded_digest = captured["detection"]["body"]["incident"]["event_hash"]
    result = EvidenceVerifier.verify_legacy(DETECTION, recorded_digest)
    assert result.valid and result.algorithm == "legacy_sha256"
    assert not EvidenceVerifier.verify_legacy(DETECTION, "malformed").valid
    assert not EvidenceVerifier.verify_legacy({**DETECTION, "confidence": 0.96}, recorded_digest).valid
    v2 = EvidenceVerifier(HashProvider(HashAlgorithm.SHA256))
    assert not v2.verify_digest(DETECTION, Digest(HashAlgorithm.SHA256, recorded_digest)).valid


def test_merkle_empty_single_odd_and_position_binding():
    provider = HashProvider()
    leaves = [{"i": index} for index in range(3)]
    encoded = [canonical_bytes(leaf) for leaf in leaves]
    empty = MerkleTree([], provider)
    single = MerkleTree(encoded[:1], provider)
    odd = MerkleTree(encoded, provider)
    duplicated = MerkleTree(encoded + encoded[-1:], provider)
    assert len({empty.root, single.root, odd.root, duplicated.root}) == 4
    with pytest.raises(ValueError):
        empty.proof(0)
    assert not single.proof(0).siblings
    assert verify_proof(encoded[0], single.proof(0), provider=provider, expected_root=single.root,
                        expected_index=0, expected_leaf_count=1)
    proof = MerkleProof.from_dict(odd.proof(2).to_dict())
    assert len(proof.siblings) == 1
    verifier = EvidenceVerifier(provider)
    assert verifier.verify_inclusion(leaves[2], proof, expected_root=odd.root, expected_index=2, expected_leaf_count=3).valid
    assert verifier.verify_inclusion(leaves[2], proof, expected_root=odd.root, expected_index=1,
                                     expected_leaf_count=3).reason == "proof_mismatch"
    assert not verifier.verify_inclusion(leaves[2], proof, expected_root=duplicated.root, expected_index=2,
                                         expected_leaf_count=4).valid
    assert verifier.verify_inclusion(leaves[2], proof, expected_root=Digest(HashAlgorithm.SHA256, "0" * 64),
                                     expected_index=2, expected_leaf_count=3).reason == "algorithm_mismatch"


@pytest.mark.parametrize("changes", [
    {"index": True}, {"index": -1}, {"index": 2}, {"leaf_count": 0}, {"leaf_count": 2**64},
    {"siblings": []}, {"siblings": ["0" * 64]}, {"siblings": ["0" * 128] * 65},
    {"siblings": "0" * 128}, {"algorithm": "unknown"}, {"extra": None},
])
def test_malformed_merkle_proofs_are_rejected(changes):
    provider = HashProvider()
    proof = MerkleTree([b"a", b"b"], provider).proof(0).to_dict()
    with pytest.raises(ValueError):
        MerkleProof.from_dict(proof | changes)


def test_persistent_chain_atomicity_and_trusted_head(tmp_path):
    path = tmp_path / "ledger.db"
    provider = HashProvider(dual_hash=True)
    store = SQLiteHashChain(path, provider)
    store.initialize()
    store.initialize()
    assert store.head() == GENESIS
    first = store.append({"id": "first"}, expected_head=GENESIS)
    assert first.prev_hash is None
    head = ChainHead(first.position, first.digest)
    with pytest.raises(ChainConflict):
        store.append({"id": "stale"}, expected_head=GENESIS)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "CREATE TRIGGER reject_update BEFORE UPDATE ON v2_chain_head "
            "BEGIN SELECT RAISE(ABORT, 'interrupted update'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="interrupted update"):
        store.append({"id": "aborted"}, expected_head=head)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP TRIGGER reject_update")
        assert db.execute("SELECT count(*) FROM v2_chain_events").fetchone() == (1,)
    second = store.append({"id": "second"}, expected_head=head)
    assert second.prev_hash == head.digest
    trusted_head = ChainHead(second.position, second.digest)
    reopened = SQLiteHashChain(path, provider)
    assert reopened.verify(trusted_head)
    assert not reopened.verify(head)
    assert not reopened.verify(replace(trusted_head, digest=Digest(provider.algorithm, "0" * 128)))
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE v2_chain_events SET secondary_digest = NULL WHERE position = 1")
    assert not reopened.verify(trusted_head)
    with pytest.raises(ChainConflict, match="policy"):
        SQLiteHashChain(path, HashProvider()).initialize()


def test_concurrent_compare_and_set_has_one_winner(tmp_path):
    store = SQLiteHashChain(tmp_path / "race.db", HashProvider())
    store.initialize()
    ready = Barrier(2)

    def append(index):
        ready.wait(timeout=5)
        try:
            return store.append({"writer": index}, expected_head=GENESIS)
        except ChainConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as executor:
        winners = [record for record in executor.map(append, range(2)) if record is not None]
    assert len(winners) == 1
    assert store.verify(ChainHead(1, winners[0].digest))


@pytest.mark.parametrize(("statement", "reason"), [
    ("DELETE FROM v2_chain_head", "head is missing"),
    ("DROP TABLE v2_chain_events", "schema is incomplete"),
])
def test_initialize_rejects_existing_database_damage(tmp_path, statement, reason):
    path = tmp_path / "damaged.db"
    store = SQLiteHashChain(path, HashProvider())
    store.initialize()
    store.append({"id": "first"}, expected_head=GENESIS)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(statement)
    with pytest.raises(ChainConflict, match=reason):
        store.initialize()
