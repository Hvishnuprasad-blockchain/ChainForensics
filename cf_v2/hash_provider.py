"""Validated digest policies and the V2 hashing boundary."""

import hashlib
import re
from dataclasses import dataclass
from enum import IntEnum
from hmac import compare_digest, digest as hmac_digest

from Crypto.Hash import keccak

from cf_v2.canonical import VERSION, canonical_bytes
from cf_v2.flags import Flags, HashAlgorithm, Switch, load_flags

ALGORITHM_IDS = {
    HashAlgorithm.SHA512: 1,
    HashAlgorithm.SHA256: 2,
    HashAlgorithm.SHA3_256: 3,
    HashAlgorithm.KECCAK256: 4,
    HashAlgorithm.SHA512_256: 5,
}
SECONDARY_ALGORITHM = HashAlgorithm.SHA256


class PayloadType(IntEnum):
    MERKLE_LEAF = 0
    MERKLE_NODE = 1
    MERKLE_ROOT = 2
    EVIDENCE = 3
    CHAIN_EVENT = 4


class UnsupportedAlgorithm(ValueError):
    """An algorithm is unknown or unavailable in this runtime."""


def algorithm_id(value: HashAlgorithm | str) -> HashAlgorithm:
    try:
        return HashAlgorithm(value)
    except ValueError:
        raise UnsupportedAlgorithm("Unknown V2 hash algorithm") from None


def digest_size(algorithm: HashAlgorithm) -> int:
    return 64 if algorithm == HashAlgorithm.SHA512 else 32


@dataclass(frozen=True, slots=True)
class Digest:
    algorithm: HashAlgorithm
    hex: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "algorithm", algorithm_id(self.algorithm))
        if (
            type(self.hex) is not str
            or len(self.hex) != 2 * digest_size(self.algorithm)
            or re.fullmatch("[0-9a-f]+", self.hex) is None
        ):
            raise ValueError("Invalid digest encoding or length")

    def to_bytes(self) -> bytes:
        return bytes.fromhex(self.hex)


@dataclass(frozen=True, slots=True)
class HashProvider:
    algorithm: HashAlgorithm = HashAlgorithm.SHA512
    dual_hash: bool = False

    @staticmethod
    def gateway_mac(key: bytes, signed: bytes) -> bytes:
        """Sign the standard JWS signing input with HS512."""
        return hmac_digest(key, signed, "sha512")

    def __post_init__(self) -> None:
        object.__setattr__(self, "algorithm", algorithm_id(self.algorithm))
        if type(self.dual_hash) is not bool:
            raise ValueError("Dual hash policy must be boolean")
        if self.dual_hash and self.algorithm != HashAlgorithm.SHA512:
            raise ValueError("Dual hashing requires a SHA-512 primary")
        if self.algorithm == HashAlgorithm.SHA512_256:
            self._raw_digest(b"", self.algorithm)

    @classmethod
    def from_flags(cls, flags: Flags | None = None) -> "HashProvider":
        flags = load_flags() if flags is None else flags
        return cls(flags.hash_algo, flags.dual_hash == Switch.ON)

    @staticmethod
    def _raw_digest(payload: bytes, algorithm: HashAlgorithm) -> bytes:
        if algorithm == HashAlgorithm.KECCAK256:
            return keccak.new(digest_bits=256, data=payload).digest()
        try:
            return hashlib.new(algorithm.value, payload).digest()
        except ValueError:
            raise UnsupportedAlgorithm(f"{algorithm.value} is unavailable in this runtime") from None

    @classmethod
    def _framed_digest(cls, payload: bytes, kind: PayloadType, algorithm: HashAlgorithm) -> Digest:
        if type(payload) is not bytes or type(kind) is not PayloadType:
            raise ValueError("Expected bytes and a V2 payload type")
        header = bytes((kind,)) + b"CFV2" + bytes((VERSION, ALGORITHM_IDS[algorithm]))
        framed = header + len(payload).to_bytes(8, "big") + payload
        return Digest(algorithm, cls._raw_digest(framed, algorithm).hex())

    def digest(self, payload: bytes, kind: PayloadType) -> Digest:
        return self._framed_digest(payload, kind, self.algorithm)

    def digest_pair(self, payload: bytes, kind: PayloadType) -> tuple[Digest, Digest | None]:
        primary = self.digest(payload, kind)
        secondary = self._framed_digest(payload, kind, SECONDARY_ALGORITHM) if self.dual_hash else None
        return primary, secondary

    def evidence(self, value: object) -> tuple[Digest, Digest | None]:
        return self.digest_pair(canonical_bytes(value), PayloadType.EVIDENCE)

    def matches(
        self,
        payload: bytes,
        kind: PayloadType,
        expected: Digest,
        secondary: Digest | None = None,
    ) -> bool:
        if expected.algorithm != self.algorithm or self.dual_hash != (secondary is not None):
            return False
        primary, calculated_secondary = self.digest_pair(payload, kind)
        if not compare_digest(primary.hex, expected.hex):
            return False
        return secondary is None or (
            secondary.algorithm == SECONDARY_ALGORITHM
            and compare_digest(secondary.hex, calculated_secondary.hex)
        )
