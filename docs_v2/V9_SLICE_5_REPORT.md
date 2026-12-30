# V9 Slice 5 controlled implementation and qualification

**V9 SLICE 5 INCOMPLETE — BLOCKERS REMAIN**

The accepted starting checkpoint was owner approval `15657722962447f2f1d26b8945b715fa50311791`, implementation `809318c5c35ffb15f09d329389685b6cea080689` and qualification `8794333ddd12afdb6460d5b1eedb71b7a91dce3a`. Preflight reconciled the master prompt, approved architecture, Slice 5 proposal, V3 anchoring ADR and V9 failure ADR. The selected implementation is `ca986a9e1bce2e40e4479918afe0c8eb6fb0a1cd`, which follows initial implementation `ae19d91943ff3f499722ff540733101ada229524`. The final Python run used the committed source and test inputs. [Slice 5 architecture](V9_SLICE_5_ARCHITECTURE_PROPOSAL.md) · [Slice 4 approval](V9_SLICE_4_REPORT.md)

## Implementation and safety

| Paths | Delivered behavior |
| --- | --- |
| `contracts_v2/PolicyLedger.sol` | Separate ordered ledger with immutable algorithm, administrator and writer enrollment, full digest references, expected-head and sequence checks, identity deduplication and canonical event evidence. |
| `cf_v2/tx_firewall/migration.py` | Additive transactional staging and backfill without rewriting decision bytes, append-only guards, status and empty rollback. |
| `cf_v2/tx_firewall/anchor.py` | Private loopback transport, exclusive worker reservation, durable prepared transaction and send intent, independent receipt checks against canonical blocks, deduplication, reorganization correction and holds. Includes restored-journal reconciliation against a trusted checkpoint before release. |
| `cf_v2/tx_firewall/guardian.py` and `contracts_v2/fixtures/V9PauseFixture.sol` | Scoped pause call construction for disposable fixtures, role and runtime checks, projection freshness review, and read-only revalidation of consumed approval and actual wallet authority. Fixture setup and the positive pause transaction run through disposable Hardhat actors. The reviewer holds no signing or execution capability. |
| `tests_v2/test_v9_journal.py`, `integration_v2/test_v9_local.py`, `test_v2/PolicyLedger.test.js` | Deterministic worker, migration, contract, role, local-chain, and focused performance qualification. |

The worker is explicitly constructed with a disposable ledger enrollment and services the approved V3 acceptance boundary independently of proxy forwarding. Critical records stage in the decision transaction and make preceding work due immediately. Ordinary records become due at 32 or one second. Inclusion remains provisional until three confirmations. The worker uses a separate SQLite reservation to exclude concurrent dispatch without holding the decision journal writer during RPC. Prepared worker bytes are compared against a newly constructed scoped anchor before sending. A changed head prevents that dispatch. Orphans append correction events, and deep divergence latches a hold.

The 100 ms journal admission budget and current feature flag defaults remain in force. Operational enforcement, guardian execution and wallet transaction execution remain disabled. Local wallet checks used a consumed approval, the enrolled wallet, runtime identity, canonical state and the current V8 revision. They rejected an unconsumed approval, a mismatched account, stale evidence, expiry and a cleared allowance. A successful review left the allowance unchanged. Wallet authority and evidence can change again after observation and must be revalidated by any separately authorized future executor. A local rewrite before a trusted checkpoint or on-chain anchor remains outside the local hash chain's guarantees. V8 genuine operational validation remains deferred.

## Results and retained attempts

| Run | Result |
| --- | --- |
| Contract attempts 1–3 | WSL temporary storage exhausted before compile. Shared-memory workspace compiled four sources, then the CLI rejected the unsupported test option. The next invocation hit a Windows-to-WSL carriage-return argument. All three failures were retained. [Storage](../baseline/v9-slice5/contracts-1.log) · [CLI](../baseline/v9-slice5/contracts-2.log) · [Command terminator](../baseline/v9-slice5/contracts-3.log) |
| Contract qualification and regressions | **21 passed in 4 s**, including 10 new cases and 11 existing ledger and recovery-registry cases. Used the cached compiler, pre-generated Python Merkle vectors and explicit no-TypeChain. Hardhat emitted a deprecation warning for the existing-era connection API. [Focused contracts](../baseline/v9-slice5/contracts-4.log) · [Combined contracts](../baseline/v9-slice5/contracts-5.log) |
| Initial Python setup failure | 97 passed, 1 failed, 5 setup errors in 61.95 s. PowerShell treated the single-line workspace value as a character before setting the fixture path. The ordinary 31-record batching case also tripped its fixture rate cap, producing a legitimate critical decision. Corrected the path and isolated the batching fixture from that cap. [Receipt](../baseline/v9-slice5/focused-1.log) |
| First executable focused run | 103 passed, 1 failed in 37.38 s. Overhead exceeded p95. The next invocation accidentally reused this run's log filename. The recovered tool receipt metrics and outcome are preserved separately. [Recovered summary](../baseline/v9-slice5/focused-overhead-first-summary.md) |
| Expanded run after immutable-role optimization | 311 passed, 1 failed in 48.22 s. Overhead p95 was 15.219 ms, p99 21.189 ms. [Receipt](../baseline/v9-slice5/focused-2.log) |
| Final focused run | **311 passed, 1 failed, 0 skipped in 51.79 s**. **367 of 406** core statements covered (**90.39%**). The failing test was the unchanged proxy overhead limit. One Starlette TestClient deprecation warning. [Receipt](../baseline/v9-slice5/focused-3.log) |
| Protected integrity | Both isolated manifests independently verified **107/107** before and after testing. Approved V1 paths, manifests, editor fixtures and all V2 contracts present at V8 approval have an empty diff against that approval. [Postflight](../baseline/v9-slice5/protected.log) |

More than 32 new journal, anchoring, migration and guardian fixture cases ran. Deterministic and actual-chain evidence covered duplicate identity rejection, full SHA-512 words, rollback and restore in hold, writer contention, lost acknowledgement, exact signed-identity recovery, canonical fork correction, and guardian/ADMIN separation. The live fork fixture observed one canonical ledger event after recovery. The final approval race produced one consumption, 14 immediate replay rejections and one explicit journal admission gap. A retry was rejected as a replay. The unchanged fixture separately checks that external journal and projection contention preserve approval state. Approved proxy, decoder, rules, policy, approval, flags, gateway and hashing tests were included in the applicable Python regressions. [Final focused receipt](../baseline/v9-slice5/focused-3.log)

## Performance and blocker

Both probes used WSL2, Python 3.14.4, Node 22.22.1 and an isolated Hardhat loopback chain in shared-memory storage. These focused probes provide local evidence only. The full matched workload, resource-controlled campaigns and final V9 qualification require separate authorization.

| Focused measure | Samples and result | Approved limit |
| --- | --- | --- |
| Durable-to-final anchor latency | Five records at one decision per second with one-second blocks and three confirmations. Median **3.126 s**, p95 **3.204 s**, p99 **3.204 s**, maximum **3.204 s**, zero errors. | p95 ≤10 s, maximum ≤20 s. Passed this probe. |
| Additional proxy latency while anchoring | 40 matched loopback reads per arm, comparing the proxy with the worker idle and active. Median **8.381 ms**, p95 **37.552 ms**, p99 **224.165 ms**, maximum **224.165 ms**, zero request errors. | p95 ≤15 ms, p99 ≤40 ms. Failed both limits. |

The overhead exceeded the approved limit on the three executed probes. Removing repeated immutable-role reads and then reusing the verified head at send time did not resolve the failure. The focused performance blocker remains after two correction attempts. No limits were changed. Slice 5 owner approval and final V9 qualification remain pending.
