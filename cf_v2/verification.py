"""Public offline verification against caller-supplied trusted digests and policies."""

from dataclasses import dataclass

from cf_v2.canonical import CanonicalizationError, canonical_bytes
from cf_v2.hash_provider import Digest, HashProvider, PayloadType
from cf_v2.legacy_sha256 import LegacySha256Verifier
from cf_v2.merkle import MerkleProof, verify_proof


@dataclass(frozen=True, slots=True)
class VerificationResult:
    valid: bool
    algorithm: str
    reason: str


@dataclass(frozen=True, slots=True)
class EvidenceVerifier:
    provider: HashProvider = HashProvider()

    def verify_digest(
        self, evidence: object, expected: Digest, secondary: Digest | None = None
    ) -> VerificationResult:
        algorithm = self.provider.algorithm.value
        if expected.algorithm != self.provider.algorithm:
            return VerificationResult(False, algorithm, "algorithm_mismatch")
        try:
            payload = canonical_bytes(evidence)
        except CanonicalizationError:
            return VerificationResult(False, algorithm, "invalid_evidence")
        valid = self.provider.matches(payload, PayloadType.EVIDENCE, expected, secondary)
        return VerificationResult(valid, algorithm, "verified" if valid else "digest_or_policy_mismatch")

    def verify_inclusion(
        self,
        evidence: object,
        proof: MerkleProof,
        *,
        expected_root: Digest,
        expected_index: int,
        expected_leaf_count: int,
    ) -> VerificationResult:
        algorithm = self.provider.algorithm.value
        if expected_root.algorithm != self.provider.algorithm or proof.algorithm != self.provider.algorithm:
            return VerificationResult(False, algorithm, "algorithm_mismatch")
        try:
            leaf = canonical_bytes(evidence)
        except CanonicalizationError:
            return VerificationResult(False, algorithm, "invalid_evidence")
        valid = verify_proof(
            leaf,
            proof,
            provider=self.provider,
            expected_root=expected_root,
            expected_index=expected_index,
            expected_leaf_count=expected_leaf_count,
        )
        return VerificationResult(valid, algorithm, "verified" if valid else "proof_mismatch")

    @staticmethod
    def verify_legacy(evidence: object, expected: str) -> VerificationResult:
        valid = LegacySha256Verifier.verify(evidence, expected)
        return VerificationResult(valid, LegacySha256Verifier.algorithm, "verified" if valid else "legacy_mismatch")
