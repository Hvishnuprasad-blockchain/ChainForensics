# ADR V2-003 — On-chain and off-chain verification

Status: Proposed for explicit owner approval with the Slice 2 ledger design.

The contract records full digests and roots for all five V2 algorithms. `verifyProof` supports only SHA-256 and Keccak-256 and uses their EVM-native operations. Known algorithms 1, 3 and 5 revert with `UnsupportedProofAlgorithm(algoId)`. The public Python library verifies evidence for those algorithms against independently obtained anchors. The public API and CLI will call that library.

The native proof takes canonical leaf bytes and a full root reference by identity. It looks up the anchored leaf count using the complete root's duplicate key. It uses the caller's expected zero-based index and the anchored count to derive directions and odd-node promotion, consuming siblings in bottom-up order. Digest words use the 256-bit layout from ADR V2-002. Root and leaf encodings match the Slice 1 profile byte for byte.

```text
frame = abi.encodePacked(
    uint8(tag), bytes4(0x43465632), uint8(1), uint8(algoId), uint64(payload.length), payload
)
leaf payload   = canonical UTF-8 bytes
node payload   = left digest || right digest
root payload   = uint64(leafCount) || top digest
```

Use tags 0, 1 and 2 for those three payload types. Check the root's algorithm and layout, require an anchored root, and reject an out-of-range index, a leaf longer than 1,048,576 bytes or a missing or extra sibling. The path has at most 64 iterations. Use widened arithmetic for the next level's ceiling division. Explicit custom errors cover unknown algorithms, unsupported proof algorithms, invalid layout, unanchored roots, oversized leaves, invalid positions and malformed proof lengths. A well-formed proof returns false when its accumulated root differs from the anchored root.

The contract verifies inclusion of supplied bytes. The off-chain verifier handles canonicalization, expected algorithm policy, the evidence's correspondence to an event anchor, optional secondary digests and legacy SHA-256. Callers obtain anchors independently from the intended network and ledger at the chosen confirmation depth. A batch anchor commits to an ordered window and leaf count. Reconciliation checks that the reconstructed leaves correspond to the event records and positions in that window. Unanchored trailing records remain provisional. [Framing and chain rules](HASHING_RULE.md).
