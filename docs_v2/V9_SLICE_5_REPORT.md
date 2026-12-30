# V9 Slice 5 controlled implementation and qualification

**V9 SLICE 5 REMEDIATION FAILED — BLOCKERS REMAIN**

## Targeted remediation checkpoint

Resumed on `main` at `5b218676c3cf2f678109c5af3e119d938b4db6bf`, whose parent is original Slice 5 implementation `ca986a9e1bce2e40e4479918afe0c8eb6fb0a1cd`. Verified accepted Slice 4 approval `15657722962447f2f1d26b8945b715fa50311791`. The index was empty. The recovered work consisted of two unstaged source and test edits, one untracked profiler, completed baseline and profiling receipts, and five completed repeats from the interrupted command. The recovered three files accounted for 253 additions and 21 deletions. All were retained.

The dominant measured contribution to proxy tail latency was waiting for the shared loopback RPC while the worker made serial requests. In the first profile the worst paired request grew from 14.301 to 55.791 ms, of which its RPC wait grew from 11.838 to 52.452 ms. Worker RPC accounted for 199.143 ms of 382.086 ms across three steps. SQLite admission peaked at 1.659 ms and transaction body plus commit at 0.429 ms. A second profile counted 55 HTTP requests, including 21 chain-ID calls, and measured 183.925 ms of worker thread CPU over 325.663 ms wall time. The idle control with no worker RPC measured 2.079 ms p95 and 5.272 ms p99. The differences support shared RPC and worker CPU contention as contributors. The profiles cannot assign individual RPC waits to node CPU, scheduler delay or transport queueing. [First profile](../baseline/v9-slice5-remediation/profile-ac81c919445d47b39a6357f68c078f5d.log) · [Second profile](../baseline/v9-slice5-remediation/profile-d2cf102f0f554759b14f0448961e5fe6.log) · [Idle control](../baseline/v9-slice5-remediation/idle-control-3d4137dfe4cd455a9a23cf269db8cf7d.log)

Remediation implementation `165b3581bfa18d1928cfd74edf6f051a9433a370` groups bounded read-only RPC calls on the pinned worker endpoint. The recovered batching profile reduced HTTP requests from 55 to 19 and chain-ID calls from 21 to 3. Three sample operations fell from 199.873 to 47.645 ms in that comparison. The resumed change also groups final nonce and current-head validation before send, rejects malformed read state, and retains response correlation, pinned runtime and canonical checks, and the durable send intent. The proxy request path, journal admission, receipt verification and exact signed-identity reconciliation are outside the code diff. [Candidate profile](../baseline/v9-slice5-remediation/candidate-profile-4549fa7f50dc4c29896b1405b2c3f477.log)

| Changed file | Purpose |
| --- | --- |
| `cf_v2/tx_firewall/anchor.py` | Scope and validate batched reads while preserving chain, role, nonce and send checks. |
| `tests_v2/test_v9_journal.py` | Check reordered replies and rejection of incomplete, duplicate, error and invalid-ID replies and write methods. |
| `scripts_v2/v9_anchor_profile.py` | Reproduce the phase timings and diagnostic idle control. Qualification runs omit the profiler. |

The earlier filename collision is documented in the original report below. The recovered console excerpt and historical reconstruction have distinct provenance. New attempts each use a unique identifier and create the receipt before appending output. [Recovered tool excerpt](../baseline/v9-slice5-remediation/recovered-original-tool-excerpt.txt) · [Historical reconstruction](../baseline/v9-slice5/focused-overhead-first-summary.md)

### Requalification results

Qualification evidence is committed at `4923e40b759fcf53ef5544a021b2899946529afc`. Each timing run used 40 sequential loopback reads per arm, the original paired differences and the original percentile calculation on the WSL2 disposable Hardhat fixture. The limits are 15 ms p95 and 40 ms p99. All new timing receipts are indexed in the repository map.

| Attempt | p95 ms | p99 ms | Outcome |
| --- | ---: | ---: | --- |
| Original Slice 5 final | 37.552 | 224.165 | Both limits exceeded |
| Untouched reproduction | 19.186 | 33.411 | p95 exceeded |
| Original profiles 1 and 2 | 23.342 / 16.913 | 41.492 / 21.136 | Both exceeded in profile 1. p95 exceeded in profile 2. |
| Diagnostic idle control | 2.079 | 5.272 | Diagnostic only |
| Recovered batching profile | 12.879 | 14.068 | Diagnostic only |
| Recovered batching repeats 1–5 | 10.773 / 16.376 / 18.204 / 112.520 / 19.028 | 14.733 / 17.746 / 19.517 / 142.103 / 20.432 | 1 of 5 passed |
| Final implementation full Python run | 20.110 | 25.142 | p95 exceeded |
| Final implementation repeats 1–5 | 13.303 / 15.138 / 12.580 / 14.996 / 13.625 | 18.527 / 26.632 / 20.544 / 23.448 / 16.222 | 4 of 5 passed |

- Focused worker and canonical-fork regression passed 35 cases in 6.76 s. All 21 contract cases passed in 4 s with no-TypeChain and the existing Merkle vectors. [Focused Python](../baseline/v9-slice5-remediation/focused-aef24f03645a40688257dafbaa05cc70.log) · [Contract run](../baseline/v9-slice5-remediation/contracts-e91ef210dd2d4435a21d01f51edcf140.log)
- Full Slice 5 Python qualification recorded **316 passes and one performance failure** in 49.05 s. Core statement coverage was **417/467 (89.29%)**. The approved 16-way redemption fixture recorded one consumption, 15 replay rejections and zero admission gaps. The five-record finality probe at one decision per second, one-second blocks and three confirmations measured **3.065 s median and 3.082 s p95, p99 and maximum**, with zero errors. The full run's proxy overhead median was 0.879 ms and maximum was 25.142 ms. The proxy timing run reported zero RPC errors. [Full Python receipt](../baseline/v9-slice5-remediation/full-8a156062fb444a44aeefab2a981e0c76.log)
- Both protected baselines independently verified 107/107 before and after qualification. The V8 protected diff was empty. Existing controls keep operational enforcement, guardian execution and wallet transaction execution disabled. V8 genuine operational validation remains deferred. [Postflight](../baseline/v9-slice5-remediation/protected-a914923e4fb14cc99c43ffb76ebd9e34.log)

The final implementation improved the measured tails and met the p99 bound on every final run. The p95 bound remains a blocker because the full suite and the second independent repeat exceeded it. Both measured correction attempts and all failures are recorded. A further change to the worker architecture requires owner authorization. Slice 5 approval and final V9 qualification remain pending.

## Original Slice 5 qualification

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
