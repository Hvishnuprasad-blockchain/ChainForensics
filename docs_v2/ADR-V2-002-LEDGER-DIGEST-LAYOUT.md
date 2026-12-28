# ADR V2-002 — ForensicLedgerV2 digest layout and state transitions

Status: Approved by the owner for proposal commit `9e8714a`.

## Digest representation and ABI

A digest reference is the ABI tuple `(uint8 algoId, bytes32 hi, bytes32 lo)` in that order. The event and batch streams carry separate, immutable algorithm IDs chosen at deployment. The deployment profile defaults both to SHA-512. The contract accepts any defined algorithm at deployment and rejects a write whose algorithm differs from the selected stream policy.

| ID | Algorithm | Digest words |
| --- | --- | --- |
| 0 | Genesis sentinel | Both words zero. Accepted only as a previous-head reference. |
| 1 | SHA-512 | `hi` is the first 32 digest bytes and `lo` is the last 32 bytes. |
| 2 | SHA-256 | `hi` is the full digest and `lo` is zero. |
| 3 | SHA3-256 | `hi` is the full digest and `lo` is zero. |
| 4 | Keccak-256 | `hi` is the full digest and `lo` is zero. |
| 5 | SHA-512/256 | `hi` is the full digest and `lo` is zero. |

The genesis reference is `(0, bytes32(0), bytes32(0))`, with both sequence counters and covered event position at zero. A correctly encoded all-zero digest under a real algorithm remains distinguishable from genesis by its algorithm ID.

```text
constructor(address admin, address guardian, uint8 eventAlgoId, uint8 batchAlgoId)
anchorEvent(bytes32 digestHi, bytes32 digestLo, (uint8,bytes32,bytes32) prevHash, uint8 algoId)
anchorBatchRoot(bytes32 rootHi, bytes32 rootLo, uint64 leafCount, uint8 algoId, (uint8,bytes32,bytes32) prevRoot)
verifyProof(bytes canonicalLeaf, (uint8,bytes32,bytes32) root, uint64 index, bytes32[] siblings) view returns (bool)
eventHead() view returns ((uint8,bytes32,bytes32) digest, uint64 position)
batchHead() view returns ((uint8,bytes32,bytes32) root, uint64 batchNumber, uint64 lastEvent)
setWriter(address writer, bool enabled)
pause()
unpause()
```

Each event and batch write carries the complete expected previous reference. Compare the three fields with the persisted head. Derive duplicate keys as `keccak256(abi.encode(bytes32("ChainForensicsV2.digest"), algoId, hi, lo))`, using standard ABI encoding and all words. Event and batch keys use separate mappings. The key serves only as a lookup commitment. Storage, events, and head comparisons use full digest references.

## Ordering and authority

| Operation | Preconditions | Atomic state change |
| --- | --- | --- |
| Anchor event | Active writer, unpaused, valid digest and policy, current previous head, unseen digest, sequence capacity | Advance the event sequence and full head, mark the digest seen and emit `EventAnchored` with position, writer and both full references. |
| Anchor batch root | Active writer, unpaused, valid root and policy, current previous root, unseen root, nonempty batch, enough unbatched event anchors and batch sequence capacity | Advance the independent batch root and number. Cover the next contiguous window of event positions and store its size and inclusive end. Emit `BatchRootAnchored` with writer, batch number, covered range and both full references. |
| Set writer | ADMIN, nonzero writer address distinct from ADMIN and GUARDIAN, status change | Grant or revoke membership and emit `WriterStatusChanged`. Available while paused. |
| Pause | GUARDIAN, currently unpaused | Pause event and batch writes and emit `Paused`. |
| Unpause | ADMIN, currently paused | Resume event and batch writes and emit `Unpaused`. |

The batch window starts at the prior covered position plus one. Bound `leafCount` using the difference between the event head position and the prior covered position before computing the inclusive end. This gives reconciliation a committed mapping from a batch index to event position. A stale competing write reverts. Duplicate keys prevent a head from returning to an earlier digest or root in the same stream. Event positions range from 1 through `2^63 - 1`, matching the SQLite chain. Batch numbers are checked `uint64` counters.

ADMIN and GUARDIAN are distinct, nonzero, immutable addresses. Neither can hold WRITER membership. Deployment starts unpaused with an empty writer set and emits `LedgerConfigured`. Administration and guardian recovery rely on the separately managed role accounts. Head reads and proof verification remain available while paused.

Use custom errors for role and pause failures, unknown and policy-mismatched algorithms, malformed digest references, stale event and batch heads, event and root duplicates, invalid batch capacity, sequence limits, invalid writer addresses, and unchanged writer status. The proof ADR defines its specific error paths. No write calls an external contract.

## Storage and gas

Store each head's two full digest words and pack counters and the pause flag where practical. Duplicate detection uses one entry per event digest. Each batch entry packs its number, leaf count and inclusive end in a single word. Emit historical previous and current digests and ranges in logs for replay. Anchors use a bounded set of storage operations. Proof verification follows at most 64 levels. Slice 3 will measure deployment, writer grant and revoke, pause and unpause, both digest widths for both anchor operations, and both native proof algorithms.

Owner review covers the full previous-reference ABI, fixed per-stream algorithm policies, contiguous batch windows, and immutable separate ADMIN and GUARDIAN accounts. [Native and off-chain proof decision](ADR-V2-003-ON-CHAIN-VERIFICATION.md).
