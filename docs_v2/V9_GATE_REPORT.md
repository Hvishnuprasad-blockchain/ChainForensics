# V9 controlled experimental qualification gate

The subsequent Sprint V9 controlled functional release has its own qualification record and approval. The original matched and external validation gates remain in the completion matrix. [Controlled functional qualification](V9_CONTROLLED_FUNCTIONAL_QUALIFICATION.md) · [Owner approval](V9_CONTROLLED_FUNCTIONAL_APPROVAL.md) · [Original requirements](V2_ORIGINAL_COMPLETION.md)

## Final owner approval

**CHAINFORENSICS V2 CONTROLLED EXPERIMENTAL MILESTONE — APPROVED AND COMPLETE.**

The owner explicitly approved qualified candidate `a1ab472b17c9a77f51ccfc05c30efbe2a19b32f0` and final qualification evidence `3fb2045b66b8ce8b496b021789dc9cf278e38831`. Annotated tag `v2-V9-experimental-approved` points to this approval record and identifies both commits in its annotation. All seven required exact-candidate hosted checks passed on draft PR #9. The npm audit reported zero findings. Original and corrected cumulative coverage was 87.32% and 87.34%, respectively. Both historical manifests verified 107/107. The only authorized protected V7 implementation delta is the documented heartbeat read-path amendment. [Draft PR #9](https://github.com/Hvishnuprasad-blockchain/ChainForensics/pull/9)

**Original full V9 qualification remains incomplete.** The seven performance failures retain their original results and limits under the accepted experimental-only exceptions. Deferred requirements remain open. Production readiness is unestablished. Operational enforcement, guardian execution and wallet transaction execution remain disabled. V8 genuine operational validation remains deferred.

## Amended candidate experimental closure

**V9 CONTROLLED EXPERIMENTAL MILESTONE COMPLETE — READY FOR FINAL OWNER APPROVAL**

The exact candidate is `a1ab472b17c9a77f51ccfc05c30efbe2a19b32f0`. The V9 runtime remains `2ef9f94`; the separately authorized V7 heartbeat amendment is `c8a962f`. Draft PR #9 and its merge tree match the candidate. The earlier failed qualification and audit receipts remain preserved below. [Draft PR #9](https://github.com/Hvishnuprasad-blockchain/ChainForensics/pull/9) · [Hosted merge tree](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/hosted-merge.json)

**PASSED** all seven unchanged exact-candidate hosted checks: Lint, Full Test Suite + Coverage, Smart Contract Tests, regression, security, coverage-and-dependencies and V2 integrity. The hosted V2 integration suite recorded **111 passes and 3 skips**, with all eight V7 integration cases passing. Hosted cumulative V2 recorded **921 and 925 passes** with **88.15% coverage** in both baselines and four skips per baseline. Skips receive zero pass credit. [Final check rollup](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/hosted-20261231-153719-005.json) · [V2 integrity](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/hosted-v2/integration.log) · [Hosted cumulative](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/hosted-regression/)

**PASSED** locally. Twenty-two targeted tests passed, including six deterministic retry cases and the unchanged SQL guard. Both cumulative lanes passed the affected V7 integration tests and golden API. The original lane recorded **431 passes, 2 skips, 87.32% coverage**. The corrected lane recorded **435 passes, 2 skips, 87.34% coverage**. Skips receive zero pass credit. The npm audit reported **zero findings** using the original high-severity gate. [Targeted tests](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/targeted.log) · [Cumulative receipt](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/cumulative/raw.log) · [Audit](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/npm-audit.json)

**PASSED** protected integrity. Both historical manifests independently verified **107/107** before and after. The original V7 and V8 tags are preserved. The successor has the single authorized V7 heartbeat protected delta recorded below. All other checked protected paths matched their approved inputs. [Preflight](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/protected-before/raw.log) · [Postflight](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/protected-after/raw.log)

The prior exact-input V9 decoder, independent rule and authorization, generated stateful, redemption and anchoring receipts retain their recorded scope. The authorized heartbeat snapshot handling does not change those V9 implementations. The hosted checks qualify the successor's affected integration paths. Historical performance receipts remain bound to the measured candidates. All seven accepted performance exceptions and associated independent-repeat misses stay documented as failed measurements accepted for the controlled experimental milestone only. Concurrency 8, original enforce and operational execution, further performance remediation, V8 genuine operational validation and production readiness remain **DEFERRED — NOT EXECUTED**. Operational execution controls remain disabled.


## Owner-authorized V7 heartbeat protected amendment

The owner authorized the single runtime path `cf_v2/health/components.py` after evidence commit `d64be0f`. Implementation `c8a962ff84545f7a9ad7c35b042588c0326fb5f2` keeps the heartbeat snapshot query and write transactions. After closing the original connection, it retries a busy read at most once on a fresh connection with the remaining part of the original 200 ms SQLite wait budget. Persistent busy, exhausted budget and unrelated SQLite errors surface to the caller. [Targeted verification](../baseline/v9-experimental/heartbeat-amendment-mybdgkja/targeted.log)

| Protected V7 file | Original Git blob and SHA-256 | Authorized successor Git blob and SHA-256 |
| --- | --- | --- |
| `cf_v2/health/components.py` | `cb6fc611262dabfcd2787784e64f27172b7671bf` / `a3107a929deed0c427317e824836414d635320e78a370f2a5d463d44cd3bd893` | `7609fa8518c4caa3ad89724e3e5a2557b84cacb7` / `c04723fe13f7d3ac497a68ed4045b7a5a256f32bed36b2a5ad73ebabbfeaf097` |

The V7 and V8 approval tags retain the original blob. The historical 107-path manifests retain their original contents. Successor verification checks both approved tags, both exact blobs, the original protected paths, and the rest of the V7 health and approved runtime paths. The protected V7 runtime diff is the single authorized file above.


## V7 SQLite contention authorization boundary

Hosted V2 integrity on `71b8e77` failed during two reads at `cf_v2/health/components.py:136`. Both tests intentionally use a fresh heartbeat database per case, shared with the worker processes under test. Each store operation opens and closes its own connection. The reader has no open write transaction, and the writer commits or rolls back before closing. The failure is in the approved runtime read path. Review found no cross-test path reuse or leaked connection that would support a fixture-only correction. V8 history records the same failure mode before the npm changes. [Hosted failure](../baseline/v9-experimental/dependency-mybcml70/successor-integrity-failed.log) · [V8 history](V8_GATE_REPORT.md)

A bounded WSL probe on SQLite 3.46.1 confirmed that an ordinary WAL write reservation permits the heartbeat snapshot. It observed zero busy errors across 640 snapshot reads and 640 write attempts on a fresh database. The precise exclusive-lock event in CI remains unconfirmed. SQLite documents that WAL cleanup and recovery can return SQLITE_BUSY to readers. [Probe receipt](../baseline/v9-experimental/sqlite-contention-mybdbd8z/repro.log) · [SQLite WAL documentation](https://sqlite.org/wal.html#sometimes_queries_return_sqlite_busy_in_wal_mode)

The minimum proposed runtime change is to handle transient SQLITE_BUSY in `HeartbeatStore.latest()` with a fresh-connection retry bounded by the existing 200 ms total read budget. Other errors and persistent contention still propagate. Preserve the query, write transactions and checkpoint policy. This requires separate authorization for the approved V7 implementation and a targeted regression for transient and persistent locks before hosted verification. No runtime or test behavior changed. The candidate remains blocked at the prior hosted result.


## Final one-shot dependency successor

Runtime `2ef9f947523fc5fd1511132c669599d8c089f296`. Exact candidate `71b8e773850bf46aed05ee7a949400e0dd1a217f`, tree `cb174173e8ebb76c8b14616ffd3c1480fa84c9e8`. Local qualification receipts `5b9c8d1` and previous hosted closure receipts `4b9b391` are retained. The PR merge tree matches the successor. [Draft PR #9](https://github.com/Hvishnuprasad-blockchain/ChainForensics/pull/9) · [Tree binding](../baseline/v9-experimental/dependency-mybcml70/successor-merge.json)

**V9 FINAL CLOSURE BLOCKED — SPECIFIC OWNER DECISION REQUIRED**

Six of seven unchanged hosted checks **PASSED**: coverage-and-dependencies, regression, security, Lint, Full Test Suite + Coverage and Smart Contract Tests. The original npm high-severity gate reported zero findings on the exact successor. **FAILED**: V2 integrity. Two existing V7 local integration cases failed with `sqlite3.OperationalError: database is locked` at `HeartbeatStore.latest()`: the capture ingestion and correlation cohort, and the upstream process-loss case. The hosted phase reported 109 passes, two failures and three skips. V8 receipts also record startup lock errors in this Python path. The observed evidence does not establish that the npm changes caused the failures. Owner authorization is required to address the V7 gate outside the dependency-only scope. [Final hosted checks](../baseline/v9-experimental/dependency-mybcml70/hosted-20261231-150020-243.json) · [Passing audit](../baseline/v9-experimental/dependency-mybcml70/successor-hosted-audit.log) · [Failed integrity log](../baseline/v9-experimental/dependency-mybcml70/successor-integrity-failed.log)

### Dependency remediation and retained evidence

The previous original-policy audit reported 24 findings, including 10 high. Hardhat remained at 3.18.0, ethers at 6.18.0, and the toolbox at 4.0.0. The locked ws dependency shared by ethers and Hardhat went from 8.23.1 to 8.23.4. Hardhat Verify 3.1.2 removed its obsolete ethers v5 and elliptic dependency branch. The Mocha-specific pins select glob 15.0.20, minimatch 11.0.31 and serialize-javascript 7.1.3. Semver moved to 7.8.6. The newer glob and minimatch majors are scoped to Mocha, whose affected test discovery ran successfully. The existing Zod helper package, integrity and before/after byte pins were verified. Its provenance records the new lock digest. Root protected manifests, toolchain compatibility checks, audit scope and thresholds were preserved. [Baseline audit](../baseline/v9-experimental/dependency-mybcml70/audit-before.json) · [Complete dependency delta](../baseline/v9-experimental/dependency-mybcml70/lock-delta.log)

**PASSED** clean npm installation with strict peer validation, seven local compatibility and loopback transport tests, 21 contract tests, and the unchanged npm audit with **zero findings**. Both protected manifests independently verified **107/107**, with an empty protected diff against V8. The setup receipts preserve the initial lock fingerprint and missing scratch-fixture config failures. [Local verification](../baseline/v9-experimental/dependency-mybcml70/affected-gates.log) · [Audit JSON](../baseline/v9-experimental/dependency-mybcml70/audit-targeted.json) · [Protected verification](../baseline/v9-experimental/dependency-mybcml70/protected.log)

The predecessor's 20,000 decoder inputs and 19,200 generated operations use the unchanged Python dependencies and fixture inputs, without running the Node toolchain. Its 433 focused passes, 90.06% V9 coverage, two 87.30% cumulative lanes and 56 local-chain and redemption cases remain preserved under the predecessor. The successor's hosted checks exercise the dependency-affected regression paths. Historical timing remains bound to the measured predecessors, including the 3.113-second focused finality result, and cannot establish successor matched-load performance. No new local latency qualification was run. [Prior exact local evidence](../baseline/v9-experimental/successor-20261231-myb4fxhv/registration.log)

### Owner performance exceptions and deferred requirements

Each listed result is **FAILED — OWNER EXCEPTION ACCEPTED FOR CONTROLLED EXPERIMENTAL MILESTONE ONLY**. Thresholds retain their original values.

| Measurement | Actual / limit (ms) |
| --- | ---: |
| Historical focused additional anchoring p95 | 21.369 / 15 |
| Matched monitor median | 53.991 / 10 |
| Matched monitor p95 | 83.259 / 25 |
| Matched monitor p99 | 173.012 / 50 |
| Matched monitor maximum | 662.811 / 150 |
| Matched anchoring p95 | 39.871 / 15 |
| Matched anchoring p99 | 82.226 / 40 |

The historical focused independent-repeat p95 failures of 21.491 ms and 19.569 ms retain the same focused evidence disposition and original 15 ms gate. Earlier failed receipts and matched simulation results remain available below. [Historical focused evidence](V9_SLICE_5_REPORT.md) · [Matched evidence](../baseline/v9-experimental/successor-20261231-myb4fxhv/matched-1/matched-c1-summary.json)

**DEFERRED — NOT EXECUTED** for this milestone: concurrency-8 matched qualification, further latency remediation, original enforce implementation and qualification, operational execution qualification, V8 genuine operational validation and production readiness qualification. Original V9 completion requires the deferred implementation and applicable qualification, including meeting the original performance limits on both matched lanes. Operational use additionally requires authorized enrollment, explicit role and wallet authority, independent trusted checkpoints, durable storage and validated recovery. Operational enforcement, guardian execution and wallet transaction execution are disabled. The scope remains controlled experimental monitoring and evidence validation on disposable, enrolled loopback fixtures.


## January 10 experimental release closure decision

**V9 EXPERIMENTAL MILESTONE CLOSURE BLOCKED — OWNER DECISION REQUIRED**

Runtime `2ef9f947523fc5fd1511132c669599d8c089f296`, candidate `397ea93df5615821d166f1a3427d9141e1d82a9c`, and local evidence `5b9c8d15c9c8281a17043cf3114e199e3d5ec29c` are bound to the recorded results. PR #9 ran the existing checks on attempt 1. The hosted merge tree matched the candidate tree `943f27908a78b92be0c2d74a301efa4c3ab5b68a`. [Draft PR #9](https://github.com/Hvishnuprasad-blockchain/ChainForensics/pull/9) · [Hosted binding](../baseline/v9-experimental/closure-mybc1aff/hosted-merge.json)

**PASSED** locally for the frozen candidate are the SQL safety guard, 433 focused tests at 90.06% V9 coverage, 19,200 generated stateful operations, 56 local-chain and redemption tests, finality p95 and maximum 3.113 s, and both cumulative and golden API baselines at 87.30% coverage. The two cumulative skips per baseline receive zero pass credit. The earlier 20,000 decoder cases and 21 contract cases retain their exact-input credit. Exact-candidate local secret scans reported zero unresolved findings. Both protected manifests independently verified 107/107 at closure with an empty V8 protected diff. [Local successor evidence](../baseline/v9-experimental/successor-20261231-myb4fxhv/registration.log) · [Closure integrity](../baseline/v9-experimental/closure-mybc1aff/integrity.log) · [Evidence input comparison](../baseline/v9-experimental/closure-mybc1aff/retained-evidence-binding.log)

### Hosted checks

Six of seven required checks **PASSED**: Lint, Full Test Suite + Coverage, Smart Contract Tests, regression, security, and integrity. **FAILED**: coverage-and-dependencies. The locked npm audit exited 1 with 24 findings (9 low, 5 moderate, and 10 high). The earlier local dependency audit receipts used identical inputs and a prior advisory snapshot. The current hosted failure is a mandatory blocker. [Final hosted results](../baseline/v9-experimental/closure-mybc1aff/poll-276dd45627f44f82967af8db686c8a3b.json) · [Failed audit log](../baseline/v9-experimental/closure-mybc1aff/coverage-and-dependencies-failed.log)

### Measured performance and owner disposition

| Requirement | Measured against original limit | Disposition |
| --- | --- | --- |
| Historical focused anchoring p95 | 21.369, 21.491 and 19.569 ms against 15 ms | FAILED — OWNER EXCEPTION ACCEPTED FOR EXPERIMENTAL MILESTONE ONLY |
| Concurrency-1 monitor p95 | 83.259 ms against 25 ms | FAILED — OWNER EXCEPTION ACCEPTED FOR EXPERIMENTAL MILESTONE ONLY |
| Concurrency-1 monitor p99 | 173.012 ms against 50 ms | FAILED — OWNER EXCEPTION ACCEPTED FOR EXPERIMENTAL MILESTONE ONLY |
| Concurrency-1 anchoring p95 | 39.871 ms against 15 ms | FAILED — OWNER EXCEPTION ACCEPTED FOR EXPERIMENTAL MILESTONE ONLY |
| Concurrency-1 anchoring p99 | 82.226 ms against 40 ms | FAILED — OWNER EXCEPTION ACCEPTED FOR EXPERIMENTAL MILESTONE ONLY |
| Concurrency-1 monitor median | 53.991 ms against 10 ms | FAILED — no explicit owner exception |
| Concurrency-1 monitor maximum | 662.811 ms against 150 ms | FAILED — no explicit owner exception |
| Concurrency-1 simulation | 3.490 / 30.980 / 83.862 / 282.007 ms against 15 / 50 / 125 / 300 ms | PASSED |

**DEFERRED — NOT EXECUTED** for the January 10 milestone are concurrency-8 matched qualification, further performance remediation, original enforce-mode implementation and qualification, operational action execution qualification, V8 genuine operational validation, and production deployment qualification. Historical failed and successful qualification receipts remain preserved below. Before future full V9 qualification, resolve the performance failures under the original thresholds, qualify both matched concurrency lanes and separately authorize and verify enforce behavior. Operational enrollment requires verified chain, contract and wallet scope, role-separated credentials, trusted checkpoints, and tested recovery and hold procedures. The experimental scope is enrolled disposable loopback monitoring and evidence validation. Operational enforcement, guardian execution and wallet transaction execution remain disabled.


## Successor qualification disposition

**V9 CONTROLLED EXPERIMENTAL QUALIFICATION BLOCKED — OWNER DECISION REQUIRED**

Candidate `397ea93df5615821d166f1a3427d9141e1d82a9c` used frozen SQL-only runtime `2ef9f947523fc5fd1511132c669599d8c089f296`. The registered concurrency-1 lane survived the session interruption and completed all five rounds without a restart. The lane recorded 2,000 timed requests and zero unexpected errors per arm, with 50 warmups excluded per arm per round. All 15 proxy-arm audits accounted for their expected decisions and canonical submissions without evidence gaps. Each of the five anchoring arms finalized all 224 decisions including warmups. The service elapsed time was 16 min 21.217 s, inside the shared 2-vCPU, 4-GiB, 30-minute envelope. [Registration](../baseline/v9-experimental/successor-20261231-myb4fxhv/registration.log) · [Matched results](../baseline/v9-experimental/successor-20261231-myb4fxhv/matched-1/matched-c1-summary.json) · [Raw receipt](../baseline/v9-experimental/successor-20261231-myb4fxhv/matched-1/raw.log)

| Concurrency-1 additional latency | Median (ms) | p95 (ms) | p99 (ms) | Maximum (ms) | Disposition |
| --- | ---: | ---: | ---: | ---: | --- |
| Monitor vs. direct | 53.991 | 83.259 | 173.012 | 662.811 | **FAILED** against 10 / 25 / 50 / 150 |
| Simulation vs. monitor | 3.490 | 30.980 | 83.862 | 282.007 | **PASSED** against 15 / 50 / 125 / 300 |
| Anchoring vs. monitor | 7.527 | 39.871 | 82.226 | 288.096 | **FAILED** against p95 15 and p99 40 |

The historical focused p95 exception remains **EXCEPTED** for its recorded evidence only. The new monitor and anchoring failures require owner disposition. The registered stop condition left concurrency-8 and exact-candidate hosted checks **unexecuted and required**.

- **PASSED** SQL readiness 36, focused 433 at 90.06% V9 coverage, 19,200 stateful operations, 56 local-chain and redemption tests, and finality p95 and maximum 3.113 s. The focused historical p95 case was deselected and received zero pass credit. [Focused](../baseline/v9-experimental/successor-20261231-myb4fxhv/focused/raw.log) · [Stateful](../baseline/v9-experimental/successor-20261231-myb4fxhv/stateful/raw.log) · [Chain and races](../baseline/v9-experimental/successor-20261231-myb4fxhv/chains/raw.log)
- **PASSED** both cumulative baselines at 87.30%, including the unchanged SQL guard and golden API. V2 recorded 425 and 429 passes, respectively, with two skips each. [Cumulative](../baseline/v9-experimental/successor-20261231-myb4fxhv/cumulative/raw.log)
- **PASSED** exact-candidate local history and tree scans with zero unresolved findings. The four prior dependency checks, 20,000 decoder cases and 21 contract cases were carried forward on identical relevant inputs. [Security and dependency receipt](../baseline/v9-experimental/successor-20261231-myb4fxhv/security/raw.log)
- **PASSED** both manifests independently at 107/107 before and after, with an empty protected diff against V8. [Before](../baseline/v9-experimental/successor-20261231-myb4fxhv/protected-before/raw.log) · [After](../baseline/v9-experimental/successor-20261231-myb4fxhv/protected-after/raw.log)

Operational enforcement, guardian execution and wallet transaction execution remain disabled. V8 genuine operational validation remains deferred.



## Authorized SQL and coverage-scope successor

The owner authorized three SQL-only runtime files and correction of the declared V1–V8 cumulative coverage scope. Runtime refrozen at `2ef9f947523fc5fd1511132c669599d8c089f296`. Journal write admission keeps the original 100 ms bound with an integer-indexed set of bounded SQLite PRAGMA statements. Migration, rollback and worker selections use fixed SQL. The existing guard and journal readiness run passed 36 tests. [Readiness receipt](../baseline/v9-experimental/sql-scope-myb4dq3t/targeted-readiness.log)

The cumulative configuration omits only the separately qualified V9 namespace. Shared modules remain in cumulative measurement, and both the cumulative and independent V9 floors remain 85%. The previous 64.94% measurements and SQL failures remain failed.

Reuse the predecessor’s 20,000-case decoder receipt and 21-case contract receipt. The frozen SQL edits do not affect the decoder driver’s proxy fixture, which has no journal and launches no observation worker. Decoder, ABI, proxy, driver and imported fixture inputs are identical. Contract sources, contract tests, Hardhat configuration, Merkle-vector inputs and locks are identical. Rerun focused, stateful, local-chain and redemption, both cumulative baselines and the outstanding retained gates. Preserve the original focused p95 exception only.

## Registered experimental campaign result

**V9 CONTROLLED EXPERIMENTAL QUALIFICATION BLOCKED — OWNER DECISION REQUIRED**

The only registered campaign ran candidate `afaf633d09296455a7758b9f7e7c4e21bfaf5f70` with frozen runtime `7161e50972baba8782f5753d200cbecba07d4cdd`. It stopped at the mandatory cumulative gate. [Registration](../baseline/v9-experimental/campaign-20261231-myb383h6/registration.log)

| Gate | Recorded disposition |
| --- | --- |
| Frozen runtime and protected manifests | **PASSED**. Both manifests verified 107/107 before and after. The protected diff against V8 approval was empty. [Before](../baseline/v9-experimental/campaign-20261231-myb383h6/lanes/protected-before/raw.log) · [After](../baseline/v9-experimental/campaign-20261231-myb383h6/lanes/protected-after/raw.log) |
| Focused cases and coverage | **PASSED**. 433 tests in 42.83 s, 90.03% V9 core coverage. The independent oracle matrix contributed 180 cases in addition to the existing rule fixtures. The RPC and decoder area ran 74 cases, policy and approval 74, and journal and local integration 39. The historical focused p95 test was deselected and received zero pass credit. [Python receipt](../baseline/v9-experimental/campaign-20261231-myb383h6/lanes/focused/raw.log) · [JUnit](../baseline/v9-experimental/campaign-20261231-myb383h6/lanes/focused/pytest.xml) |
| Focused finality | **PASSED**. Five decisions at one per second, one-second blocks, three confirmations, zero errors. p95 and maximum both 3.088 s against 10 s and 20 s. [Focused receipt](../baseline/v9-experimental/campaign-20261231-myb383h6/lanes/focused/raw.log) |
| Decoder | **PASSED**. Eight seeds, 20,000 unique inputs. 6,672 JSON-RPC, 6,664 signed-envelope and 6,664 registered-ABI cases. [Seed and count receipt](../baseline/v9-experimental/campaign-20261231-myb383h6/lanes/decoder/raw.log) |
| Stateful | **PASSED**. Eight seeds, 800 unique sequences, 19,200 credited operations, and 1,600 generated FW03 checks. [Seed and count receipt](../baseline/v9-experimental/campaign-20261231-myb383h6/lanes/stateful/raw.log) |
| Races and local chain | **PASSED**. 32 redemption races at concurrency 16 and 24 actual-chain trials, including eight unhealthy cases. All 56 tests passed in 89.54 s. [JUnit and raw output](../baseline/v9-experimental/campaign-20261231-myb383h6/lanes/chains/raw.log) |
| Contracts | **PASSED**. 21 tests in 5 s with TypeChain disabled. [Contract receipt](../baseline/v9-experimental/campaign-20261231-myb383h6/lanes/contracts/raw.log) |
| Original cumulative regression | **FAILED**. V1 Python (141 tests), V1 contracts (seven cases), golden API, and both local manifest checks passed. V2 recorded **424 passed, one failed and two skipped** in 205.09 s. `test_v2_sql_safety` failed, and total coverage was **64.94%** against **85%**. [Summary](../baseline/v9-experimental/campaign-20261231-myb383h6/cumulative-recovery/cumulative/lanes/original-summary.md) · [V2 log](../baseline/v9-experimental/campaign-20261231-myb383h6/cumulative-recovery/cumulative/lanes/original/pytest-v2.log) |
| Corrected cumulative regression | **FAILED**. V1 Python, V1 contracts, golden API and local manifest checks passed. V2 recorded **428 passed, one failed and two skipped** in 213.25 s. The same SQL-safety test failed and total coverage was **64.94%**. [Summary](../baseline/v9-experimental/campaign-20261231-myb383h6/cumulative-recovery/cumulative/lanes/corrected-summary.md) · [V2 log](../baseline/v9-experimental/campaign-20261231-myb383h6/cumulative-recovery/cumulative/lanes/corrected/pytest-v2.log) |
| Exact-candidate final security, retained matched-load and hosted checks | **Unexecuted, still required**. The mandatory cumulative failure blocked progression. No pass credit or new performance exception applies. The frozen-runtime security preflight receipts cited below are separate. |

The existing cumulative SQL guard rejected dynamically assembled SQL in frozen V9 sources, including journal and migration statements. The cumulative runner ran the V1–V8 suites separately from V9, while its existing coverage command still measured the entire `cf_v2` tree, including 1,946 unmeasured V9 statements. The recorded 64.94% remains a failed gate. The focused 90.03% remains a separate result. Recovering the cumulative setup used hash-verified Hypothesis and sortedcontainers wheels in a disposable overlay after the first invocation stopped before collecting tests. The original CRLF candidate-binding fault and all raw receipts remain preserved. Neither measured cumulative sublane was repeated. [Setup recovery](../baseline/v9-experimental/campaign-20261231-myb383h6/cumulative-recovery/setup.log) · [Campaign receipts](../baseline/v9-experimental/campaign-20261231-myb383h6/registration.log)

The next owner decision is whether to authorize targeted remediation of the SQL-guard incompatibilities and a cumulative coverage measurement that matches its declared scope, while preserving the original 85% floor. A new measured qualification campaign requires authorization. Operational enforcement, guardian execution and wallet transaction execution remain disabled. V8 genuine operational validation remains deferred.


## Owner amendment and candidate

The owner explicitly amended the January 10, 2027 milestone to include controlled experimental V9 and conditionally accepted Slice 5 focused evidence. Frozen implementation is `7161e50972baba8782f5753d200cbecba07d4cdd`. Controlled qualification is `253fa1df4f984ea7f6a66ef8ee332f2b34d2c3b9`, report `a5dd0212d222dbc14e7482d6023c58d0c0f373fc`, and diagnostics `3d8ffc3b7f43f0b1d01664c4fa4108ece763c616`. The runtime, contracts, and V9 test sources are identical across those checkpoints. Exact hosted qualification for the amended candidate remains open.

**EXCEPTED — FAILED — OWNER EXCEPTION ACCEPTED FOR CONTROLLED EXPERIMENTAL MILESTONE ONLY.** The original focused additional proxy p95 threshold is 15 ms. The full suite and repeats 2 and 4 measured 21.369, 21.491 and 19.569 ms. All controlled p99 results met 40 ms. Python recorded 317 passes and one failure in 54.57 s. All 21 contract cases passed. Core coverage was 424/473 statements (89.64%). Finality p95 and maximum were 3.125 s. Preserve all receipts. Any new retained matched-load failure needs its own disposition. [Slice 5 evidence](V9_SLICE_5_REPORT.md)

## Pre-campaign evidence map

| Retained requirement | Evidence and disposition |
| --- | --- |
| Focused proxy, rules, decoder, policy and approval | Prior focused receipts cover monitor forwarding and non-interference, decoder fixtures, mode guards, recommendations, stale approvals, replay and contention. These are supporting evidence for the final 150 independent verdict fixtures, at least 20 conflicts, 48 RPC/decoder and ADR cases and 40 policy/token cases. Final counts and independent-oracle false allow/block denominators remain open. [Proxy](V9_SLICE_2_REPORT.md) · [Rules](V9_SLICE_3_REPORT.md) · [Approval](V9_SLICE_4_REPORT.md) |
| Journal, on-chain, freshness and authority | Controlled evidence covers at least 32 focused cases, PolicyLedger integrity, V3-critical staging, crash and reorganization recovery, pause role separation, and no-dispatch authority revalidation. Coverage and focused finality passed for their exact inputs. Generated, race and local-chain final counts remain open. [Slice 5 evidence](V9_SLICE_5_REPORT.md) |
| Decoder fuzz and generated stateful cases | Open. Eight decoder seeds and 20,000 unique cases, eight stateful seeds with 19,200 credited operations, at least 32 activations per retained fault class and 1,000 FW03 evaluations. Also 32 concurrency-16 races and at least 24 actual-chain trials including eight unhealthy trials. Earlier focused repetitions receive no generated credit. |
| Retained matched-load measurements | Open. Five alternating runs, 400 timed requests per arm plus 50 excluded warmups per run, at concurrency 1 and 8. Keep the 50/25/25 request mix and unchanged monitor, simulation and anchoring thresholds. The focused 40-read probe supplies no matched-load credit. |
| Protected integrity | **PASSED** for prior controlled qualification and diagnostics, with both manifests at 107/107 and empty V8 protected diff. Final campaign requires independent before and after verification. |
| Both cumulative lanes, golden API, dependency, security and hosted results | Open for the amended candidate. Reuse earlier receipts only after exact relevant-input comparison. Hosted results must bind to the exact candidate. |

## Tooling and preflight

Added standalone deterministic generated drivers, a fixture-only verdict oracle, real disposable local-chain and redemption fixtures, matched-loopback timing arms, and the one-shot lane runner. No runtime source changed. Collection and limited readiness probes receive zero campaign credit. The exact frozen history scan and canonical LF tree scan reviewed nine approved historical findings each, with zero unresolved. The first checkout archive scan remains preserved as a setup fault because the checkout filesystem CRLF conversion changed the pinned comparison bytes. GitHub Actions was available at the authenticated read-only preflight. Exact hosted checks remain open.

## Deferred original requirements and operating limits

**DEFERRED** for this milestone are original enforce-mode implementation and qualification, positive and negative operational execution evidence, enforce-specific matched performance, further focused p95 remediation, V8 genuine operational validation and production deployment and readiness. Do not credit deferred cases as passed. Operational enforcement, guardian execution and wallet transaction execution remain disabled. Guardian role tests use enrolled disposable contracts.

Only enrolled loopback routes are in scope. Signature phishing and non-routed transactions can bypass the firewall. Raw submissions are already signed when screened. Unsupported interactions, nested calls and simulation have coverage and fidelity limits. RPC observations and policy inputs require trusted enrollment and can become stale. MEV is outside scope. Monitor forwards and records recommendations. Production effectiveness and readiness remain unestablished. Operational use additionally requires separate approval, verified role-separated credentials, node and wallet enrollment, trusted checkpoints, storage durability, and tested hold and rollback procedures. [Architecture](V9_ARCHITECTURE_PROPOSAL.md) · [Failure ADR](ADR-V2-006-TX-FIREWALL-FAILURE.md) · [V8 backlog](V8_GENUINE_OPERATIONAL_VALIDATION.md)

The registered campaign stopped at the cumulative gate. See the campaign result above for outcomes and unexecuted retained requirements.

