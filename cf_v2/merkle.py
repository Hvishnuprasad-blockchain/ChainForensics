"""Ordered V2 Merkle trees and position-bound inclusion proofs."""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from cf_v2.flags import HashAlgorithm
from cf_v2.hash_provider import Digest, HashProvider, PayloadType, algorithm_id

MAX_LEAF_COUNT = (1 << 64) - 1


def _path(index: int, count: int) -> Iterator[bool | None]:
    """True means sibling on the left. None means this level promotes the node."""
    while count > 1:
        if index % 2:
            yield True
        elif index + 1 < count:
            yield False
        else:
            yield None
        index //= 2
        count = (count + 1) // 2


@dataclass(frozen=True, slots=True)
class MerkleProof:
    algorithm: HashAlgorithm
    leaf_count: int
    index: int
    siblings: tuple[Digest, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "algorithm", algorithm_id(self.algorithm))
        if (
            type(self.leaf_count) is not int
            or type(self.index) is not int
            or not 0 <= self.index < self.leaf_count <= MAX_LEAF_COUNT
        ):
            raise ValueError("Invalid Merkle leaf count or index")
        levels = sum(direction is not None for direction in _path(self.index, self.leaf_count))
        if type(self.siblings) is not tuple or len(self.siblings) != levels:
            raise ValueError("Invalid Merkle proof length")
        if any(type(item) is not Digest or item.algorithm != self.algorithm for item in self.siblings):
            raise ValueError("Invalid Merkle sibling algorithm or encoding")

    @classmethod
    def from_dict(cls, value: object) -> "MerkleProof":
        if type(value) is not dict or value.keys() != {"algorithm", "leaf_count", "index", "siblings"}:
            raise ValueError("Invalid Merkle proof fields")
        algorithm = algorithm_id(value["algorithm"])
        siblings = value["siblings"]
        if type(siblings) is not list or len(siblings) > 64:
            raise ValueError("Invalid Merkle siblings")
        return cls(algorithm, value["leaf_count"], value["index"], tuple(Digest(algorithm, x) for x in siblings))

    def to_dict(self) -> dict[str, object]:
        return {
            "algorithm": self.algorithm.value,
            "leaf_count": self.leaf_count,
            "index": self.index,
            "siblings": [item.hex for item in self.siblings],
        }


def _parent(provider: HashProvider, left: Digest, right: Digest) -> Digest:
    return provider.digest(left.to_bytes() + right.to_bytes(), PayloadType.MERKLE_NODE)


def _root(provider: HashProvider, count: int, top: Digest | None) -> Digest:
    top_bytes = b"" if top is None else top.to_bytes()
    return provider.digest(count.to_bytes(8, "big") + top_bytes, PayloadType.MERKLE_ROOT)


class MerkleTree:
    def __init__(self, leaves: Sequence[bytes], provider: HashProvider) -> None:
        self._provider = provider
        level = tuple(provider.digest(data, PayloadType.MERKLE_LEAF) for data in leaves)
        self._levels = [level]
        while len(level) > 1:
            parents = tuple(_parent(provider, level[i], level[i + 1]) for i in range(0, len(level) - 1, 2))
            level = parents + level[-1:] if len(level) % 2 else parents
            self._levels.append(level)

    @property
    def leaf_count(self) -> int:
        return len(self._levels[0])

    @property
    def root(self) -> Digest:
        top = self._levels[-1]
        return _root(self._provider, self.leaf_count, top[0] if top else None)

    def proof(self, index: int) -> MerkleProof:
        if type(index) is not int or not 0 <= index < self.leaf_count:
            raise ValueError("Invalid Merkle leaf index")
        siblings = []
        position = index
        for level, direction in zip(self._levels, _path(index, self.leaf_count)):
            if direction is not None:
                siblings.append(level[position ^ 1])
            position //= 2
        return MerkleProof(self._provider.algorithm, self.leaf_count, index, tuple(siblings))


def verify_proof(
    leaf: bytes,
    proof: MerkleProof,
    *,
    provider: HashProvider,
    expected_root: Digest,
    expected_index: int,
    expected_leaf_count: int,
) -> bool:
    if (
        proof.algorithm != provider.algorithm
        or expected_root.algorithm != provider.algorithm
        or type(expected_index) is not int
        or type(expected_leaf_count) is not int
        or proof.index != expected_index
        or proof.leaf_count != expected_leaf_count
    ):
        return False
    current = provider.digest(leaf, PayloadType.MERKLE_LEAF)
    siblings = iter(proof.siblings)
    for direction in _path(proof.index, proof.leaf_count):
        if direction is True:
            current = _parent(provider, next(siblings), current)
        elif direction is False:
            current = _parent(provider, current, next(siblings))
    return _root(provider, proof.leaf_count, current) == expected_root
