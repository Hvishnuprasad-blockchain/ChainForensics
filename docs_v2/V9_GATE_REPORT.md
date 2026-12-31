# V9 controlled experimental qualification gate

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

