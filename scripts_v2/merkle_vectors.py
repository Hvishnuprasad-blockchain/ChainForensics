"""Emit native EVM proof fixtures from the V2 Python implementation."""

import json

from cf_v2.canonical import canonical_bytes
from cf_v2.flags import HashAlgorithm
from cf_v2.hash_provider import ALGORITHM_IDS, HashProvider
from cf_v2.merkle import MerkleTree


def main() -> None:
    leaves = [canonical_bytes({"incident": i, "feature": [None, "é", 1.25, -0.0]}) for i in range(9)]
    vectors = []
    for algorithm in (HashAlgorithm.SHA256, HashAlgorithm.KECCAK256):
        for count in (1, 2, 3, 5, 8, 9):
            tree = MerkleTree(leaves[:count], HashProvider(algorithm))
            vectors.append({
                "algorithm": ALGORITHM_IDS[algorithm],
                "root": "0x" + tree.root.hex,
                "proofs": [
                    {"leaf": "0x" + leaves[index].hex(), "index": index,
                     "siblings": ["0x" + digest.hex for digest in tree.proof(index).siblings]}
                    for index in range(count)
                ],
            })
    print(json.dumps(vectors, indent=2))


if __name__ == "__main__":
    main()
