# V2 evidence hashing and verification

Python V2 evidence hashing goes through `cf_v2.hash_provider.HashProvider`. The active AST test checks direct access to the covered cryptographic libraries and Web3 hash calls from the V2 package. The separately frozen repository checksum verifier uses SHA-256 for file byte integrity.

| ID | Algorithm | Width |
| --- | --- | --- |
| 1 | `sha512` (default) | 64 bytes |
| 2 | `sha256` | 32 bytes |
| 3 | `sha3_256` | 32 bytes |
| 4 | `keccak256` | 32 bytes |
| 5 | `sha512_256` (runtime capability required) | 32 bytes |

The frame is `tag:u8 || ASCII("CFV2") || canonicalization_version:u8 || algorithm_id:u8 || payload_length:u64be || payload`. The version is currently 1. Tags are 0 for Merkle leaf, 1 for internal node, 2 for Merkle root, 3 for evidence and 4 for a chain event. Hex digests are lowercase, full-width and unprefixed. Verifiers pin the approved algorithm through their policy and validate the expected digest's identifier. Keccak-256 uses the qualified PyCryptodome implementation with Keccak's delimiter 0x01. SHA3-256 uses the standard-library implementation with the SHA3 delimiter 0x06. SHA-512/256 availability is checked without fallback. [Known-answer vectors](v2-cryptographic-vectors.json).

`V2_DUAL_HASH=on` requires primary `sha512` and secondary `sha256`. The pair uses the same payload and distinct algorithm IDs. Evidence and event verification require both digests when enabled. When disabled they require the primary alone. A pair is represented as a typed primary digest and nullable secondary digest. SQLite stores their unprefixed hex separately with the primary algorithm and the required dual policy in the singleton head row. Merkle proofs and roots use the primary algorithm. The chain commits the dual policy in each event envelope. Only the digest under the configured primary algorithm can satisfy primary verification.

## Merkle commitments

Leaves preserve the submitted sequence. A leaf payload is the canonical evidence bytes. An internal payload is the full left digest followed by the full right digest. Each level promotes its final node unchanged when the width is odd. The root payload is `leaf_count:u64be || top_digest`. The empty tree uses count zero with no top digest and has no inclusion proofs. A single leaf is hashed as a leaf and wrapped with count one.

Proof JSON contains exactly `algorithm`, `leaf_count`, `index` and `siblings`. The index is zero-based. Siblings are full digests ordered bottom-up, with no entry for a promoted position. At each level the index parity determines the side and the width determines promotion. Width advances to its ceiling half and the index to its floor half. Verification requires the expected root, algorithm, leaf count and position from the verification context. The proof parser checks the exact sibling count and each digest width. Proofs have at most 64 siblings. The root authenticates the leaf count, and the different leaf and internal tags distinguish node types.

## Persistent event ordering

The chain starts with position 0 and a null head digest. Event positions start at 1. Each event hashes the canonical envelope containing `position`, `prev_hash`, `dual_hash` and `evidence`. The first event uses a null `prev_hash`. Subsequent events use the previous full digest under the fixed chain algorithm. The canonicalization byte limit also applies to this envelope.

An explicit initialization creates the two additive V2 tables in one transaction. Each append takes SQLite's write reservation with `BEGIN IMMEDIATE`, compares the complete expected head, inserts the record and updates the head in the same transaction. The second writer using a stale head receives a conflict. A failed insert, failed head update or interrupted uncommitted transaction rolls back both writes. Default SQLite lock and durability behavior applies.

Full-chain verification uses a consistent read snapshot and compares the ordered, recomputed records with an independently trusted position and digest. A blockchain anchor can supply that external checkpoint. An anchor authenticates the covered prefix. An unanchored suffix remains provisional, and a local head by itself cannot establish completeness or reveal replacement with another internally consistent history.

## Legacy verification

`LegacySha256Verifier` calls the original V1 hash function on the V1 event representation and reports `legacy_sha256`. A V2 SHA-256 digest has its own framing and verification policy. The frozen golden detection payload and captured event digest provide the legacy fixture.
