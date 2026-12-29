# V2 integrity operations

Run the additive application with `V2_VERIFY=on python -m cf_v2` in the qualified environment. This enables `POST /v2/verify` on the existing local listener. With the flag off, the launcher uses the V1 app directly. The endpoint and `python -m cf_v2.cli verify request.json` accept the same envelope with `incident` and `proof` objects. Verification responses give `valid`, `algorithm`, `reason` and `reference`. CLI verification exits 0 for valid, 1 for invalid and 2 for malformed input or a configuration failure.

| Proof kind | Proof fields beside `kind` |
| --- | --- |
| `digest` | `primary` and optional `secondary`, each a reference with `algorithm` and `digest`. |
| `legacy` | Original V1 `digest` in lowercase hex. The incident uses the original event shape. |
| `merkle` | `root` digest reference, expected `index`, expected `leaf_count`, and `path` in the [V2 proof format](HASHING_RULE.md). |
| `anchored_merkle` | Confirmed batch number in `batch`, absolute `event_position`, and `path`. The service derives the root, index and count from the configured ledger. |

Obtain caller-supplied references from a trusted source before verification. `reference=ledger` means that the expected batch commitment came from the configured confirmation source. This verifies inclusion of the supplied evidence in that batch. Reconciliation also compares the batch to the anchored event sequence. The API caps the raw body at 1 MiB. Malformed bodies return 422, oversized bodies return 413, and an unavailable configured ledger returns 503.

Set `CF_V2_LEDGER_RPC_URL`, `CF_V2_LEDGER_ADDRESS`, `CF_V2_LEDGER_ARTIFACT`, `CF_V2_LEDGER_CHAIN_ID` and `CF_V2_LEDGER_DEPLOYMENT_BLOCK` for ledger-backed verification and reconciliation. The artifact is the compiled `ForensicLedgerV2.json`. Set `CF_V2_LEDGER_CONFIRMATIONS` to the chosen confirmation depth and `CF_V2_LEDGER_BATCH_ALGORITHM` if the batch policy differs from the event policy. `V2_HASH_ALGO` defaults to SHA-512 and `V2_DUAL_HASH` defaults to off. Run `python -m cf_v2.cli reconcile /path/to/evidence.db` to report confirmed inconsistencies, pending anchors, and unavailable sources.

Run `python -m cf_v2.cli migrate-up /path/to/evidence.db` before using the V2 persistence APIs. It adds the V2 chain and queue tables in one transaction. The explicit rollback command is `python -m cf_v2.cli migrate-down /path/to/evidence.db --confirm-v2-data-loss`. It removes the V2 tables and their data. The V1 schema and existing rows remain in place.

Use a dedicated writer account and one migrated database for that signer and deployed ledger. Construct `LedgerReader`, wrap it with `Web3AnchorTransport(reader, signing_key)`, then construct `AnchorQueue(database_path, transport)`. Queue event digests in local chain order as `AnchorOperation("event", record.digest, record.prev_hash)`. Queue each contiguous batch as `AnchorOperation("batch", root, previous_root, leaf_count)` after its members. The worker calls `run_one()`, which returns the confirmed item ID or `None` when the queue is empty.

The queue records the explicit nonce and signed transaction before submission. A retry polls the original hash and can broadcast the same bytes again. A failed transaction receipt or proven contract revert halts the queue at that item. Resolve the underlying operational failure before deciding how to resume or replace the queue. The queue never advances past that failed item automatically. Preserve the database and use the contract history to reconcile ambiguous submissions.
