# V9 Slice 5 controlled implementation and qualification

## Controlled qualification on 2026-12-31

**V9 SLICE 5 CONTROLLED QUALIFICATION FAILED — OWNER REVIEW REQUIRED**

The full-suite p95 and independent repetitions 2 and 4 exceeded 15 ms. All p99 measurements met 40 ms. Every registered lane ran once, in order, on frozen runtime `7161e50972baba8782f5753d200cbecba07d4cdd`. The qualification evidence is committed at `253fa1df4f984ea7f6a66ef8ee332f2b34d2c3b9`. [Registration](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/registration.log)

| Official lane | p95 (ms) | p99 (ms) | Service wall time (s) | Result |
| --- | ---: | ---: | ---: | --- |
| [Full focused Python](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/full.log) | 21.369 | 27.714 | 57.350 | Fail |
| [Repeat 1](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-1.log) | 13.099 | 15.255 | 8.524 | Pass |
| [Repeat 2](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-2.log) | 21.491 | 30.787 | 10.003 | Fail |
| [Repeat 3](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-3.log) | 13.974 | 15.511 | 9.385 | Pass |
| [Repeat 4](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-4.log) | 19.569 | 21.980 | 37.473 | Fail |
| [Repeat 5](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-5.log) | 12.959 | 21.986 | 9.302 | Pass |
| [Contracts](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/contracts.log) | | | 9.234 | 21 passed |

Python ran 318 cases in 54.57 s, with 317 passes and one failure in the anchoring overhead test. The focused case minimum was met. Core coverage was 424/473 statements (89.64%, minimum 85%). The five-record finality p95 and maximum were both 3.125 s (limits 10 s and 20 s), with zero errors. The contract tests took 4 s and TypeChain was disabled from the first compile. [Coverage](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/coverage.json)

AC power was online at registration and at every lane boundary. The host's AC sleep timeout was zero. Each serial lane ran in one temporary systemd user cgroup. Its runner and descendants inherited CPUs 0–1, with an aggregate two-CPU quota, 4,294,967,296-byte memory cap, zero swap and a 30-minute service deadline. Peak measured service memory was 631.6 MiB, with no OOM kills or lane timeouts. The original shared-memory fixture layout was retained. A disposable SQLite WAL/FULL probe confirmed 8,482,816 bytes of tmpfs usage charged to its cgroup. The initial cpuset setup fault was retained separately and occurred before registration. [Readiness](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/readiness.log) · [Setup fault](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17/setup.log)

Both manifests independently verified 107/107 before and after the campaign. The protected diff against `v2-V8-approved` was empty. No runtime, benchmark or threshold changed. Operational enforcement, guardian execution and wallet transaction execution remain disabled. V8 genuine operational validation remains deferred. Earlier receipts were preserved. The measured p95 failures remain the approval blocker. [Preflight integrity](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/protected-before.log) · [Postflight integrity](../baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/protected-after.log)


## Prior qualification history

**V9 SLICE 5 REMEDIATION FAILED — ARCHITECTURE REVIEW REQUIRED**

## Controlled qualification preflight

Windows reported AC offline in two checks on 2026-12-30 at 16:26 IST, with the battery at 32%. Mandatory preflight stopped before campaign registration. No official Python suite, overhead repetitions or contract suite ran, so this campaign has no latency, coverage, finality or lane timing results. The shared 2-vCPU and 4-GiB limit, suspension protection and 30-minute lane limit were not established for measurement.

Verified frozen runtime `7161e50`, prior qualification `e133db4` and prior report `4a042df`. Both manifests independently verified 107/107 and the protected diff against `v2-V8-approved` was empty. Existing evidence and disabled execution controls were preserved. V8 genuine operational validation remains deferred. [Preflight receipt](../baseline/v9-slice5-remediation/controlled-preflight-ed36e489bdc342e8904e6181c8f49838.log)

## Third performance stability review

Verified `7161e50972baba8782f5753d200cbecba07d4cdd` as the runtime implementation, `a3f636da4cb9fd7d0184d323d95e9c4147d238f3` as its qualification commit, and `b0fb0cf8cb5e3728d900ef3b80277eed565ef769` as the starting report. The approved limits are 15 ms p95, 40 ms p99, 10 s p95 and 20 s maximum finality, and at least 85% core statement coverage. Read batching and exact local signature reuse remain on the tested implementation.

Only the opt-in diagnostic profiler changed. It records httpcore connection and response-header events, a five-millisecond event-loop timer probe and WSL aggregate CPU pressure. The original fixture supplies the same 40 sequential reads per arm. The idle control substitutes an idle worker for diagnosis. Official performance runs omit the diagnostic hooks.

| Diagnostic | p95 / p99 (ms) | Timer lag across three largest paired increases (ms) | Header wait across those requests (ms) |
| --- | ---: | ---: | ---: |
| [Active 1](../baseline/v9-slice5-remediation/third-diag-1-b364dddd727349bd9e8a88d304e1d566.log) | 18.238 / 22.951 | 10.306–18.829 | 1.468–7.572 |
| [Active 2](../baseline/v9-slice5-remediation/third-diag-2-3c14a4251c0b40eabbe85f2e9bdaf118.log) | 15.109 / 17.217 | 7.522–10.425 | 2.418–8.552 |
| [Active 3](../baseline/v9-slice5-remediation/third-diag-3-0aa4946ccbf445be9fc6b8442e2404fd.log) | 10.827 / 19.515 | 6.716–12.084 | 1.504–2.307 |
| [Active 4](../baseline/v9-slice5-remediation/third-diag-4-73183f8bcbd04b53a8fe86b740e3ad80.log) | 12.817 / 20.369 | 8.377–16.696 | 1.592–7.363 |
| [Idle control](../baseline/v9-slice5-remediation/third-idle-59d363921d664797a5b8927791420e86.log) | 3.326 / 4.285 | 2.204–2.563 | 1.717–1.867 |

All four active runs used the same worker RPC inventory. Both timed arms opened zero new proxy TCP connections, and peak worker journal admission was 1.660–1.993 ms. The largest paired increases overlapped worker steps. They varied alongside response-header wait and timer delay, including delays on passing runs. Response-header wait includes the time before the client resumes, so it cannot distinguish Hardhat processing from socket and scheduler delay. Aggregate WSL CPU pressure was higher in the two failing diagnostic windows than in the passing windows. These observations support shared scheduling and RPC interference and leave their relative causes unresolved. They provide no safe implementation-level correction.

### Third requalification

Instrumentation commit `477ee2e0d31bebd97aa84a74b3723ac845907aad` and qualification receipt commit `e133db4906d36f2264797e49ba86cd03e8107bde` leave the tested runtime at `7161e50972baba8782f5753d200cbecba07d4cdd`. The five official repeats and full suite ran uninstrumented on the same disposable workspace. All reported zero proxy errors. Timing values below are additional milliseconds.

| Official run | Median | p95 | p99 and maximum |
| --- | ---: | ---: | ---: |
| [Full Python](../baseline/v9-slice5-remediation/third-full-fe3748335b514df688315dfab08d6fc4.log) | 1.632 | 12.497 | 16.417 |
| [Repeat 1](../baseline/v9-slice5-remediation/third-repeat-1-0e14eee7385b4d908c52b504752aea04.log) | -0.323 | 13.667 | 22.662 |
| [Repeat 2](../baseline/v9-slice5-remediation/third-repeat-2-cb08210de48044aa8a2911c52628a158.log) | -0.720 | 14.021 | 15.205 |
| [Repeat 3](../baseline/v9-slice5-remediation/third-repeat-3-4ca469f6ae5245e4bd1b24e742d80bb0.log) | 2.170 | 12.587 | 18.086 |
| [Repeat 4](../baseline/v9-slice5-remediation/third-repeat-4-c816ba5b7aab4879a5101040b4d783fe.log) | -0.180 | 9.944 | 15.261 |
| [Repeat 5](../baseline/v9-slice5-remediation/third-repeat-5-527397ddf2cd4f2c9e0b0546baf6a3ee.log) | -1.379 | 9.968 | 22.129 |

Full Python passed **318 tests in 50.51 s**, with one existing warning and **424/473 core statements covered (89.64%)**. The five-record finality probe measured **3.061 s median** and **3.083 s p95, p99 and maximum**, with zero errors. All **21 contract tests** passed in 4 s with TypeChain disabled. Both protected manifests independently verified **107/107** before and after, with an empty protected diff against V8 approval. Operational enforcement, guardian execution and wallet transaction execution remain disabled. V8 genuine operational validation remains deferred. [Python receipt](../baseline/v9-slice5-remediation/third-full-fe3748335b514df688315dfab08d6fc4.log) · [Contract receipt](../baseline/v9-slice5-remediation/third-contracts-579d76e50f85448fb6a0fb444ecdcf1c.log) · [Postflight](../baseline/v9-slice5-remediation/third-protected-41ceedb72fcd49fe9f9c1a65420e0beb.log)

The latest official series passed. The same runtime also produced the preceding official p95 failures of 16.538 and 15.929 ms. The new diagnostic series reproduced excursions under worker overlap. The combined evidence leaves performance stability unresolved. Slice 5 remains unapproved.

### Qualification environment review proposal

Use the same committed runtime, original workload, percentile calculation, sequence and acceptance thresholds in a dedicated local qualification window. Record host and WSL CPU affinity, cgroup limits, scheduler and CPU pressure, and fixture process lifecycle before each lane. Apply the existing 2 vCPU and 4 GiB qualification envelope and record competing host load. Run preregistered paired diagnostics with the existing profiler and add per-process scheduler and node-side RPC timing to distinguish host stalls from work in the worker and local node. Keep instrumented runs separate from official results. Then run all official repetitions and the full suite in the owner-approved environment, retaining every receipt. Review production architecture separately only if those comparisons show persistent worker-induced misses.

## Second targeted performance remediation

Verified clean checkpoint `036a5f42acff1fd37b6ccb53e0bb5cf55df379b4`, qualification `4923e40b759fcf53ef5544a021b2899946529afc` and implementation `165b3581bfa18d1928cfd74edf6f051a9433a370`. The previous **89.29%** statement coverage exceeded the approved **85%** minimum. The latest candidate is `7161e50972baba8782f5753d200cbecba07d4cdd`. It changes only `cf_v2/tx_firewall/anchor.py` and `integration_v2/test_v9_local.py`.

Sequential profiles ran the identical 40-request fixture alone and inside the full suite, followed by the diagnostic idle control. Isolated and full profiles both issued 18 worker HTTP requests. Isolated overhead measured **31.400 ms p95 / 43.428 ms p99**, with the three worst requests occurring outside worker steps. The full profile measured **33.320 ms p95 / 121.023 ms p99**. Its worst paired request rose from 18.053 to 139.072 ms, with the proxy RPC span rising from 14.684 to 128.383 ms while worker preparation, RPC and SQLite work overlapped. Idle control measured **4.895 ms p95 / 6.447 ms p99**. [Isolated profile](../baseline/v9-slice5-remediation/diagnostic-isolated-064288324f7f4140a3cccdb485928df6.log) · [Full profile](../baseline/v9-slice5-remediation/diagnostic-full-c9ac1e5524f6457eb2ab032a7b3b2946.log) · [Idle control](../baseline/v9-slice5-remediation/diagnostic-idle-d7e88295a06643c5948c64c9a690e64e.log)

The full profile's worker preparation used 150.914 ms wall time and 33.680 ms thread CPU over two calls, compared with 55.602 ms wall and 30.891 ms CPU in isolation. Worker RPC wall totals were 108.982 and 96.472 ms. Peak SQLite admission remained 5.899 ms, while body and commit reached 34.607 ms in the full profile and 0.448 ms in isolation. The dominant measured tail was the proxy RPC wait. The outliers outside the worker window and the gap between worker wall and CPU time support shared scheduling or transport variability alongside worker overlap. The paired profiles do not isolate a suite-lifecycle leak, connection churn, node scheduling, event-loop scheduling or physical storage as a unique cause. The existing node fixture terminates and waits for its process. Both comparison arms use the same proxy client and loopback node. No connection or storage redesign was attempted.

The transport now reuses locally signed bytes only when the immutable commitment, nonce and fee match its last preparation exactly. It still compares the hash and full bytes with the durable row before dispatch. A new transport signs afresh from the same scoped inputs and performs that comparison again. This removes duplicate signing and ABI encoding from the measured worker path. The deterministic local regression rejected tampered durable bytes before send, forced distinct preparation for a changed commitment, and verified restart signing before a valid send. Read batching, journal admission, canonical checks, lifecycle and recovery behavior stay on their existing paths.

### Second requalification results

Qualification receipts are committed at `a3f636da4cb9fd7d0184d323d95e9c4147d238f3`. Each official run used the original 40 sequential reads per arm and paired percentile calculation, with the same disposable WSL2 Hardhat fixture. Additional overhead is in milliseconds. The three diagnostics above were instrumented and are outside the official run count. All results are indexed in the repository map.

| Official run | Median | p95 | p99 and max | Result |
| --- | ---: | ---: | ---: | --- |
| Previous candidate full Python | 0.879 | 20.110 | 25.142 | p95 failed |
| Second candidate full Python | -1.115 | 11.949 | 16.726 | Passed |
| Repeat 1 | -0.138 | 10.397 | 14.744 | Passed |
| Repeat 2 | 0.788 | 12.239 | 16.051 | Passed |
| Repeat 3 | 0.060 | 10.482 | 18.224 | Passed |
| Repeat 4 | 0.735 | 16.538 | 20.842 | p95 failed |
| Repeat 5 | 1.388 | 15.929 | 20.294 | p95 failed |

- Focused regression passed **36 tests in 9.58 s**. Full Slice 5 Python qualification passed **318 tests in 50.11 s**, with one existing warning and **424/473 core statements covered (89.64%)**, above the **85%** threshold. The 16-way approval race recorded one consumption, 14 immediate replay rejections and one admission gap. The fixture verified replay rejection on retry and one durable consumption. [Focused receipt](../baseline/v9-slice5-remediation/second-focused-c91e2628609d4de28767b44f5136b569.log) · [Full Python receipt](../baseline/v9-slice5-remediation/second-full-a4f73b0e52af4a79b093a850cff72222.log)
- The five-record finality probe at one decision per second, one-second blocks and three confirmations measured **3.055 s median** and **3.081 s p95, p99 and maximum**, with zero errors. All **21 contract cases passed in 4 s** with TypeChain disabled. Both protected baselines independently verified **107/107** before and after. The protected diff against V8 approval was empty. [Contract receipt](../baseline/v9-slice5-remediation/second-contracts-0af536a6e3834bca927699baf0dfc7b4.log) · [Protected verification](../baseline/v9-slice5-remediation/second-protected-d3a27403fefa41019954d1d7e457948b.log)

All official runs had zero proxy request errors and met the 40 ms p99 budget. Two repeats exceeded the 15 ms p95 budget, so the full-suite pass does not clear the gate or establish repeatable headroom. The evidence does not establish that a material architecture change is necessary. Operational enforcement, guardian execution and wallet transaction execution remain disabled. V8 genuine operational validation remains deferred. Slice 5 remains unapproved.

## First targeted remediation record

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
