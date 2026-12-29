"""Strict verification request format shared by the API and CLI."""

import json
from dataclasses import dataclass

from cf_v2.anchor_queue import RetryableAnchorError
from cf_v2.canonical import parse_json
from cf_v2.hash_provider import Digest
from cf_v2.merkle import MAX_LEAF_COUNT, MerkleProof
from cf_v2.reconcile import SnapshotReader
from cf_v2.verification import EvidenceVerifier, VerificationResult


def _digest(value: object) -> Digest:
    if type(value) is not dict or value.keys() != {"algorithm", "digest"}:
        raise ValueError("Invalid digest reference")
    return Digest(value["algorithm"], value["digest"])


def _position(value: object, minimum: int) -> int:
    if type(value) is not int or not minimum <= value <= MAX_LEAF_COUNT:
        raise ValueError("Invalid event or leaf position")
    return value


def validate_request(body):
    """Check the shared wire structure without executing verification or ledger I/O."""
    if type(body) is not dict or body.keys() != {"incident", "proof"} or type(body["incident"]) is not dict:
        raise ValueError("Invalid verification request fields")
    proof = body["proof"]
    if type(proof) is not dict:
        raise ValueError("Invalid proof object")
    kind = proof.get("kind")
    if kind == "legacy" and proof.keys() == {"kind", "digest"}:
        digest = proof["digest"]
        if type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("Invalid legacy digest")
    elif kind == "digest" and proof.keys() in ({"kind", "primary"}, {"kind", "primary", "secondary"}):
        _digest(proof["primary"])
        if proof.get("secondary") is not None:
            _digest(proof["secondary"])
    elif kind == "merkle" and proof.keys() == {"kind", "root", "index", "leaf_count", "path"}:
        _digest(proof["root"])
        _position(proof["index"], 0)
        _position(proof["leaf_count"], 1)
        MerkleProof.from_dict(proof["path"])
    elif kind == "anchored_merkle" and proof.keys() == {"kind", "batch", "event_position", "path"}:
        _position(proof["batch"], 1)
        _position(proof["event_position"], 1)
        MerkleProof.from_dict(proof["path"])
    else:
        raise ValueError("Unknown proof kind or invalid fields")
    return body["incident"], proof


@dataclass(frozen=True, slots=True)
class VerificationService:
    verifier: EvidenceVerifier = EvidenceVerifier()
    batch_verifier: EvidenceVerifier | None = None
    reader: SnapshotReader | None = None

    def verify(self, raw: bytes) -> tuple[VerificationResult, str]:
        body = parse_json(raw)
        incident, proof = validate_request(body)
        kind = proof.get("kind")
        if kind == "legacy" and proof.keys() == {"kind", "digest"}:
            # Parse legacy JSON with its original Python number behavior after strict wire validation.
            digest = proof["digest"]
            if type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError("Invalid legacy digest")
            legacy_incident = json.loads(raw)["incident"]
            return self.verifier.verify_legacy(legacy_incident, digest), "caller_supplied"
        if kind == "digest" and proof.keys() in ({"kind", "primary"}, {"kind", "primary", "secondary"}):
            secondary = proof.get("secondary")
            return self.verifier.verify_digest(
                incident, _digest(proof["primary"]), None if secondary is None else _digest(secondary)
            ), "caller_supplied"

        verifier = self.batch_verifier or self.verifier
        if kind == "merkle" and proof.keys() == {"kind", "root", "index", "leaf_count", "path"}:
            path = MerkleProof.from_dict(proof["path"])
            return verifier.verify_inclusion(
                incident, path, expected_root=_digest(proof["root"]),
                expected_index=_position(proof["index"], 0), expected_leaf_count=_position(proof["leaf_count"], 1),
            ), "caller_supplied"
        if kind == "anchored_merkle" and proof.keys() == {"kind", "batch", "event_position", "path"}:
            path = MerkleProof.from_dict(proof["path"])
            batch = _position(proof["batch"], 1)
            position = _position(proof["event_position"], 1)
            if self.reader is None:
                raise RetryableAnchorError("Confirmation source is unavailable")
            try:
                snapshot = self.reader.snapshot()
            except ValueError as exc:
                raise RetryableAnchorError("Confirmation source is unavailable") from exc
            anchor = next((entry for entry in snapshot.batches if entry.number == batch), None)
            if anchor is None:
                return VerificationResult(False, verifier.provider.algorithm.value, "anchor_unavailable"), "ledger"
            return verifier.verify_inclusion(
                incident, path, expected_root=anchor.root,
                expected_index=position - anchor.first_event, expected_leaf_count=anchor.leaf_count,
            ), "ledger"
        raise ValueError("Unknown proof kind or invalid fields")
