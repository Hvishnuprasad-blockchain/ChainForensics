# V8 final qualification gate

**V8 APPROVED — CONTROLLED EXPERIMENTAL MILESTONE**

**GENUINE OPERATIONAL VALIDATION — DEFERRED**

## Owner-approved January 10, 2027 scope

The owner explicitly selected Option B. The January 10 milestone accepts the existing controlled experimental ThreatScore evaluation, sensitivity analysis and technical qualification. Evaluation candidate `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f` is retained. Qualification evidence `1fa59790`, the suspension decision `7c783a2`, the dataset feasibility decision `b17a086`, and the initial criteria remain in the record. This amendment authorizes the controlled scope and exact-candidate hosted qualification. The subsequent explicit approval is recorded below. [Original criteria](V8_ARCHITECTURE_PROPOSAL.md) · [Suspension decision](V8_OWNER_DECISION_REPORT.md) · [Dataset feasibility](V8_FINAL_DATASET_FEASIBILITY.md)

The original requirement, **distribution analysis on genuine incident data**, is **DEFERRED — GENUINE OPERATIONAL VALIDATION NOT COMPLETED**. The investigation found no verified authorized cohort compatible with all frozen inputs. The original CTU sample had no matching SSH authentication logs. The later inventory identified file pairs with independent authentication evidence still unverified. Alternative cohorts had unresolved access, licensing, provenance or compatibility, and a new detector would add validation and schedule uncertainty. The deferred requirement, CTU and Twente leads, and future exit criteria are recorded separately. [Future operational validation gate](V8_GENUINE_OPERATIONAL_VALIDATION.md)

## Amended milestone acceptance matrix

| Requirement | Disposition | Candidate evidence and limitations |
| --- | --- | --- |
| ThreatScore v1 and controlled sensitivity | **Passed** | Verified unchanged formula `0.30C + 0.50B + 0.15R + 0.05K`, half-even rounding and boundaries at 30, 50 and 75. The 1,400 synthetic combinations produced 41 Low, 347 Medium, 770 High and 242 Critical outcomes. The tested grid and weight perturbations describe controlled behavior. [Formula and sensitivity receipt](V8_SLICE_1_REPORT.md) |
| Recovery verification, outbox and canonical reconciliation | **Passed** | Verified the approved predicates, scoped authorization, fenced and idempotent outbox, lost acknowledgment and restart reconciliation, provisional and finalized canonical states, supported reorganization and deep-reorganization hold. Migration, backup and guarded restoration checks passed. [Implementation and focused qualification](V8_SLICE_3_REPORT.md) |
| Host integrity | **Passed for fixture integration** | Valid authenticated fixture observations reached scoring. Unauthorized, revoked, incomplete, inconsistent and out-of-scope evidence remained unscored. Production activation requires explicit enrollment. [Owner verification](V8_OWNER_DECISION_REPORT.md) |
| Generated property workload and independent oracle | **Passed** | All 16 fixed seeds, 2,560 completed sequences, 99,840 generated operations, all eight binary combinations, and 75–80 activations per required fault category. Across the credited generated and actual-chain trials there were zero false confirmations in 2,958 ineligible attempts, zero unauthorized or duplicate successful logical confirmations and zero unexplained eligible outbox omissions. [Generated receipts](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/property/summary.json) |
| Total property elapsed budget | **ELAPSED BUDGET EXCEEDED — OWNER-APPROVED SUSPENSION EXCEPTION** | Recorded elapsed duration 32,534.071 seconds against 4,800 seconds, an overage of 27,734.071 seconds. Sum of seed execution times 2,124.648 seconds. All seeds met their individual limits. The original elapsed check remains failed. [Exception evidence](V8_OWNER_DECISION_REPORT.md#property-campaign-exception) |
| Real-time and local-chain qualification | **Passed** | All 12 measured attempts completed, four healthy cases finalized and eight negative attempts had zero submissions and canonical writes. Actual-chain outage recovery, authorization, guarded restore, ambiguity and reorganization evidence remain bound to the candidate or verified identical inputs. [Measured and canonical evidence](#twelve-actual-elapsed-recovery-attempts) |
| Backward compatibility, coverage and default-off behavior | **Passed** | Preserved the V1, golden API and protected deployment checks. Original and corrected V2 suites passed within 300 seconds with 425 and 429 passes and 87.46% coverage in both lanes. V8 core statement coverage was 89.40%, above the 85% floor. Both V8 switches default to off. [Cumulative and focused receipts](#regression-security-and-failed-run-history) |
| Protected files, scans and dependencies | **Passed locally** | Both protected manifests verified all 107 paths before and after the isolated reruns. The protected diff against V7 approval was empty. The exact-candidate redacted scans found zero unresolved findings, and four prior dependency audit results were reused after identical-input checks. [Security and protected inputs](#regression-security-and-failed-run-history) |
| Genuine incident distribution | **DEFERRED — GENUINE OPERATIONAL VALIDATION NOT COMPLETED** | Controlled results support the tested experimental conditions. Operational score distributions, population effectiveness and confidence calibration remain open. [Deferred gate](V8_GENUINE_OPERATIONAL_VALIDATION.md) |
| Operational deployment | **Activation disabled** | Deployment-specific evidence authority, asset scope, credential validity and rotation, issuer independence, revocation and production signer and destination approval are prerequisites. Production readiness has not been established. [Activation prerequisites](V8_GENUINE_OPERATIONAL_VALIDATION.md#evidence-and-exit-criteria) |
| Exact-candidate hosted qualification | **Passed** | All seven required checks passed on PR #8. All four workflows reported the exact candidate SHA on attempt 1. GitHub's PR merge tree also matched the candidate tree. [Hosted qualification details](#exact-candidate-hosted-qualification) |

## Exact-candidate hosted qualification

PR #8 remains open against `main` with head `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f`. The hosted workflow runs independently record that same SHA. GitHub's merge checkout tree matched candidate tree `5196325ea30c554681dbbd2123e07e5ec37c483b`. All seven checks succeeded on their first hosted attempt. No implementation changes or hosted reruns were needed. [PR #8](https://github.com/Hvishnuprasad-blockchain/ChainForensics/pull/8) · [Verified check receipts](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/hosted/20261230T045835Z/status.txt) · [Tree verification](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/hosted/tree-verification.txt)

| Required check | Result |
| --- | --- |
| Lint (flake8) | [Success](https://github.com/Hvishnuprasad-blockchain/ChainForensics/actions/runs/52681998159/job/163038065413) |
| Full Test Suite + Coverage | [Success](https://github.com/Hvishnuprasad-blockchain/ChainForensics/actions/runs/52681998159/job/163038166921) |
| Smart Contract Tests (Hardhat) | [Success](https://github.com/Hvishnuprasad-blockchain/ChainForensics/actions/runs/52681998159/job/163038065022) |
| regression | [Success](https://github.com/Hvishnuprasad-blockchain/ChainForensics/actions/runs/52681998272/job/163038065564) |
| security | [Success](https://github.com/Hvishnuprasad-blockchain/ChainForensics/actions/runs/52681998272/job/163038065197) |
| coverage-and-dependencies | [Success](https://github.com/Hvishnuprasad-blockchain/ChainForensics/actions/runs/52681998086/job/163038065156) |
| integrity | [Success](https://github.com/Hvishnuprasad-blockchain/ChainForensics/actions/runs/52681998104/job/163038065015) |

The hosted regression artifact verifies all 107 protected files before and after each lane. Each lane passed 141 V1 Python tests, seven V1 contract tests and the golden API check. The original V2 suite passed 425 tests in 160.99 seconds and the corrected suite passed 429 tests in 163.29 seconds, each with two separately qualified wall-clock skips. The redacted hosted security findings are preserved alongside these receipts. [Hosted workflow artifacts](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/hosted/workflow-artifacts/)

CI exercised the configured test and disposable-chain workflows.

## Final owner approval

The owner explicitly approved the amended January 10, 2027 controlled experimental milestone. The annotated tag `v2-V8-approved` identifies this approval record. It binds qualified implementation `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f` and final qualification evidence `287b8290f5e13f5d26e62884b76f8ab47a12da59`. PR #8 remains open at the qualified implementation, with all seven required checks successful. [PR #8](https://github.com/Hvishnuprasad-blockchain/ChainForensics/pull/8)

Approval verification confirmed both hosted cumulative lanes and their four manifest checks, independently checked all 107 reconstructed files in each baseline, and found an empty protected-path and manifest diff from V7 approval. The verification preserved the default-off implementation and the evidence and dispositions in the amended acceptance matrix. The original property elapsed-budget failure retains its separately approved suspension exception.

Genuine operational validation remains **DEFERRED — GENUINE OPERATIONAL VALIDATION NOT COMPLETED**. This approval covers controlled experimental evidence. Production detection effectiveness and deployment readiness remain outside that evidence. Operational recovery and host-tamper activation remain disabled pending deployment-specific scope, issuer independence, credential validity and revocation, and production signer approval. V9 awaits separate owner authorization. [Separate operational qualification gate](V8_GENUINE_OPERATIONAL_VALIDATION.md)

## Historical qualification record

The following sections retain the evidence and status at the original gate before the milestone scope amendment. At that checkpoint the verdict was **V8 QUALIFICATION INCOMPLETE — OWNER DECISION REQUIRED**.

## Candidate and completion

Evaluation candidate `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f` descends from accepted Slice 3 implementation `495478b3722657851324abd36656b7ed27b2d48a`. V7 approval resolves to `ce3c649079985f5a0aa3cb68c20411f1e72d6193`. Scoring and its accepted recurrence and campaign policies, the three-check verifier, the outbox and canonical registry reconciliation, the recovery API, SQLite migration and guarded restore remain in scope. The three interrupted-session commits add fixture-only journal scoring, the generated-count correction and fault stratification, and measured and isolated chain qualification. The scoring path requires an explicitly injected fixture authority. Both V8 switches retain their default-off behavior. [Preflight and prior focused receipts](../baseline/v8-final/preflight/) · [Slice 3 report](V8_SLICE_3_REPORT.md)

| Requirement | Status and evidence |
| --- | --- |
| ThreatScore v1 | The accepted sensitivity analysis still applies to the unchanged formula. It covered 1,400 synthetic combinations. Both privileged indicators cross Critical at the documented high-confidence boundary without a minimum override. Accepted scoring and legacy compatibility tests run in the focused and cumulative selections. [Slice 1 analysis](V8_SLICE_1_REPORT.md) |
| Genuine incident distribution | **Open.** Bounded publisher and feature-contract review did not establish a genuine authorized cohort with the full compatible feature vector. No external records were imported. A separate owner decision proposal covers the narrowly scoped SSH episode detector. [Compatibility and decision proposal](V8_DATASET_DECISION.md) |
| Host scoring journal path | Fixture-qualified. A single schema-versioned journal envelope carries the four separately authenticated records. The scoped comparison resolves through the append-only ThreatScore view at base 95. Tests cover disabled, unenrolled, revoked, missing, inconsistent and mismatched-identity records. Two additional passing journal cases used authenticated measurements outside the enrolled deployment or asset and both stayed unscored. [Scope qualification](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/supplemental-recheck/) ? [Fixture-focused receipt](../baseline/v8-final/host-focused/) |
| Operational enrollment | **Open.** Owner must enroll the remediation controller, coverage observer, policy reader, independent health observer, recurrence issuer, host baseline issuer, independent collector, change-control producer, distinct comparison reviewer, registry signer and exact destination. The deployment must specify asset and subject scope, issuer independence, trust boundaries, credential validity and revocation. The gateway supplies no live host authority, and the disposable qualification stack supplies no production signing material. |
| Recovery, outbox and chain fault matrix | Twelve elapsed attempts completed. Local tests used disposable signers and actual canonical receipts for a lost acknowledgement and a supported reorganization. A restored store retained its security hold, an actual loopback connection outage was reconciled in 2.667 seconds, and a deeper reorganization at head 40 withheld a new send after the earlier confirmation was orphaned. The deterministic cases also cover transaction ambiguity, recurrence at the send boundary, concurrent claims, stale evidence, holds and immutable history. [Canonical-chain receipt](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/focused/canonical-chain.json) · [Fault-chain receipt](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/focused/fault-chain.json) |
| Hosted | **Open.** No hosted qualification receipt exists for the exact evaluation candidate. No local remote-tracking ref contains this commit. The established submission workflow requires passing local gate receipts for the same candidate. No V8 approval tag was created. |

## Twelve actual elapsed recovery attempts

The trial ran in **79.835 seconds** on one isolated Hardhat network with twelve distinct recovery identities. It used the approved windows and five-second signed observation intervals without a virtual clock. It included four finalized healthy positive cases. The eight negative cases submitted no transaction and produced no canonical confirmation. The JSON receipt records T0, admission, observation timestamps, each durable completion, witness, terminal, application intents and finalization timestamps. The required timing fixture and all of its imported code, contracts, config and pinned dependencies were byte-identical between the timing source and evaluation candidate. [Timing receipt](../baseline/v8-final/c493a265cb4a25ad8848719b5f7b565b84616b5f/timing/twelve-attempts.json) · [Reuse input proof](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/reuse/input-comparisons.txt)

| Attempt | Outcome | Terminal from T0 | Application submissions | Canonical writes | Finalized from first intent |
| --- | --- | ---: | ---: | ---: | ---: |
| Positive 0 | fully_recovered | 66.210s | 1 | 1 | 2.560s |
| Positive 1 | fully_recovered | 65.938s | 1 | 1 | 2.548s |
| Positive 2 | fully_recovered | 65.731s | 1 | 1 | 2.543s |
| Positive 3 | fully_recovered | 65.875s | 1 | 1 | 2.529s |
| Mixed 0 | still_at_risk | 65.791s | 0 | 0 | — |
| Mixed 1 | still_at_risk | 66.135s | 0 | 0 | — |
| Mixed 2 | still_at_risk | 66.077s | 0 | 0 | — |
| Mixed 3 | still_at_risk | 66.049s | 0 | 0 | — |
| Negative 0 | escalated | 66.117s | 0 | 0 | — |
| Negative 1 | escalated | 66.001s | 0 | 0 | — |
| Negative 2 | escalated | 65.772s | 0 | 0 | — |
| Negative 3 | escalated | 66.177s | 0 | 0 | — |

## Oracle and fault measurements

For actual-chain measurement, fixture-selected check vectors and source authorization define expected recovery and eligibility before the verifier runs. Registry storage, matched canonical receipt/event and independently recorded transport invocation counts are observed separately. Across the measured and outcome-matrix cases, **0 of 10** distinct negative attempts produced a canonical confirmation (**0% observed**, with zero application submissions). Six real-chain attempts were initially eligible. Five finalized and stayed canonical in the observed chain views. One was finalized before the deliberate deeper reorganization and then held unresolved. Older orphaned receipts remain in both real-chain histories. The companion registry tests rejected unauthorized and duplicate calls and retained logical uniqueness across the complete digest identity. In the supplemental loopback run, two concurrent workers produced a single finalized canonical confirmation, a recurrence before send blocked an otherwise eligible confirmation with zero sends or writes, and a conflicting RPC view stayed unresolved with zero sends or writes. Across the counted actual-chain trials, there were 11 ineligible attempts with zero writes, eight initially eligible attempts, six confirmations that remained canonical, one orphaned confirmation with a deep-reorganization hold, and one unresolved chain conflict. One accepted acknowledgement was lost and the earlier supported-reorganization receipt became orphaned. [Supplemental canonical evidence](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/supplemental-recheck/)

The generated model makes its expected eligibility from input check bits, authorization and injected recurrence/hold conditions. A separate virtual registry tracks canonical writes and eligible broadcasts and checks false finality after generated operations. Machine states exercise the eight binary vectors alongside independent faulted attempts. Initializers, excluded duplicate traces and executions above the 160 credited examples per seed are omitted. The launcher assigns isolated seeds and a per-process five-minute limit. The recovered counts below use the exact candidate receipts.

## Fixed-seed qualification

All 16 seed processes exited successfully on the recorded candidate. No seed reruns were needed to recover the workload counts. Each seed exercised all eight binary combinations. The aggregate combination counts were FFF 543, FFP 244, FPF 279, FPP 250, PFF 285, PFP 270, PPF 227, PPP 462. The final receipts credited 2,560 completed sequences and 99,840 actual generated operations, with 39 post-initialization rules per credited sequence. They excluded 57 executions above the configured per-seed credit and both probes. The credited operations comprise 5,120 admissions, 14,273 claims, 540 expiry sweeps, 14,273 observations, 54,012 outbox steps, 3,510 polls, 4,541 reads and 3,571 reopen operations. The passing receipts report no shrinking. [Seed receipts and aggregate](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/property/)

| Seed | Receipt | Execution seconds | Sequences | Operations | Eligible | Ineligible |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 8101 | passed | 159.868 | 160 | 6240 | 123 | 197 |
| 8102 | passed | 167.853 | 160 | 6240 | 171 | 149 |
| 8103 | passed | 156.023 | 160 | 6240 | 128 | 192 |
| 8104 | passed | 132.146 | 160 | 6240 | 150 | 170 |
| 8105 | passed | 127.937 | 160 | 6240 | 141 | 179 |
| 8106 | passed | 128.522 | 160 | 6240 | 135 | 185 |
| 8107 | passed | 128.750 | 160 | 6240 | 138 | 182 |
| 8108 | passed | 126.756 | 160 | 6240 | 121 | 199 |
| 8109 | passed | 129.775 | 160 | 6240 | 164 | 156 |
| 8110 | passed | 133.647 | 160 | 6240 | 141 | 179 |
| 8111 | passed | 131.669 | 160 | 6240 | 122 | 198 |
| 8112 | passed | 133.369 | 160 | 6240 | 125 | 195 |
| 8113 | passed | 124.731 | 160 | 6240 | 142 | 178 |
| 8114 | passed | 118.995 | 160 | 6240 | 119 | 201 |
| 8115 | passed | 125.927 | 160 | 6240 | 125 | 195 |
| 8116 | passed | 98.679 | 160 | 6240 | 128 | 192 |

Each seed completed within 300 seconds. The sum of seed process measurements was 2124.648 seconds. The campaign launcher receipts span 32534.071 elapsed seconds against the 4,800-second total limit, an overage of 27734.071 seconds. Windows recorded a sleep/wake interval during seed 8116, and WSL recorded only 98.679 seconds in that seed process. The campaign's elapsed-time condition remains open. Owner direction is required on whether to accept a suspended checkpoint with the per-seed timings or authorize a new uninterrupted campaign within the original limit. [Power-event and launcher timing evidence](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/property/budget-recovery.txt)

The independent model oracle recorded **0/2,947** false confirmations (0% observed), zero unauthorized successful confirmations, zero duplicate successful logical confirmations and zero unexplained missing eligible outbox rows. It classified 2,173 attempts as eligible, of which 1,858 finalized. The 315 eligible cases without finality were accounted for by 78 chain conflicts, 78 deep reorganizations, 79 nonce conflicts and 80 transaction reverts. Counting only the distinct ineligible attempts from the credited generated run and the counted actual-chain trials gives **0/2,958** false confirmations (0% observed). The actual-chain subset was 0/11 (0% observed).

| Generated fault | Activations |
| --- | ---: |
| missing | 79 |
| inconclusive | 76 |
| expired | 76 |
| out_of_order | 80 |
| duplicate_observation | 78 |
| lease_expiry | 77 |
| stale_fence | 76 |
| concurrent_claim | 80 |
| concurrent_finalization | 79 |
| recurrence_before | 76 |
| recurrence_after | 75 |
| unauthorized_admission | 79 |
| unauthorized_evidence | 78 |
| rollback_verification | 78 |
| rollback_outbox | 78 |
| restart_before_preparation | 77 |
| crash_prepared | 76 |
| crash_intent | 79 |
| crash_after_send | 76 |
| crash_after_inclusion | 77 |
| rpc_outage | 78 |
| ack_accepted | 76 |
| ack_unaccepted | 77 |
| duplicate_delivery | 78 |
| known_replacement | 78 |
| unknown_replacement | 79 |
| canonical_revert | 80 |
| receipt_mismatch | 78 |
| reorganization | 78 |
| deep_reorganization | 78 |
| security_hold | 77 |
| invalid_witness | 76 |
| unauthorized_writer | 77 |

The minimum was 75 against the required 32.

## Regression, security and failed-run history

Both cumulative runs verified the original or revised 107-path manifest before and after, passed seven V1 contract tests and 141 V1 Python tests, and passed the golden API check and loopback ledger setup. Those receipts apply to the same candidate and isolated inputs. Git showed an empty protected-path and manifest diff against the V7 approval tag. The isolated reruns exercise the affected V2 suite with the same 300-second cap, the same test selection and coverage floor, and test-level logging. [Original cumulative receipts](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/cumulative/)

| Lane | Initial V2 run | Isolated V2 rerun |
| --- | --- | --- |
| Original | Exit 124 at 300 seconds in `integration_v2/test_wallet_local.py`. Module-level logging did not identify an individual test. | Exit 0, 425 passed, two separately qualified wall-clock skips, 87.46% coverage, 243.51 seconds. Both wallet cases passed. `test_wallet_live_contract_operator_and_gateway` took 4.08 seconds for its call. Both surrounding manifests passed. |
| Corrected | Exit 1, 427 passed, two separately qualified wall-clock skips and two failures in 282.95 seconds. Both cohort tests encountered `sqlite3.OperationalError: database is locked` when `HeartbeatStore.latest()` read during startup. | Exit 0, 429 passed, two separately qualified wall-clock skips, 87.46% coverage, 241.33 seconds. The file and capture cohort calls passed in 16.39 and 16.57 seconds. Both surrounding manifests passed. |

The initial timeout overlapped with active property jobs. The isolated original rerun passed with 56.49 seconds of headroom and reached wallet readiness. The evidence is consistent with resource contention and does not establish a root cause for the timeout. The corrected lane's SQLite errors did not recur. Both cumulative lanes are complete using their initial shared checks and isolated V2 passes. [Isolated V2 rerun receipts](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/recheck-v2/)

The Windows focused coverage run measured **1,096/1,226 statements (89.40%)** across the nine V8 core modules. It ran 185 passing tests including the dedicated local-chain fault trial. Two frozen-byte assertions in that run targeted the ordinary Windows checkout, which uses Git checkout normalization and the revised tracked baseline. The two isolated cumulative lanes run those assertions against the reconstructed approved bytes and keep their own receipts. The standalone V2 contract launch initially lacked the Python Merkle-vector file. The corrected, no-TypeChain run supplied it and passed all **11** Solidity tests. [Focused evidence and retained failures](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/focused/) · [V2 contract pass](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/contract-verified/)

The exact-candidate redacted Git history and tree scans each reviewed the nine existing approved findings and reported zero unresolved. The four dependency-audit receipts passed on their recorded earlier source. The audited lockfiles, freeze, npm manifests and audit script have an empty diff against that source under the approved reuse policy. This is a reuse of the recorded audit results, without a new vulnerability database snapshot. [Redacted scan receipts](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/security/) · [Audit input proof](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/reuse/input-comparisons.txt) · [Approved audit results](../baseline/v7-qualification/f38c5159131520971188ec28c7e162e3c4c4f0ee/reuse/audit-exit-codes.txt)

The first seed probe failed because the counting filter treated the total configured steps as post-initialization rules. A second probe revealed three extra raw executions under the 160-example configuration and uneven random fault selection. The credited driver excludes initialization, de-duplicates generated traces, caps credit per seed at 160 and stratifies fault assignment. Both probe receipts are retained outside the final count. The Slice 2 TypeChain incident record is preserved. V2 qualification runs supplied the no-TypeChain flag, and the initial isolated original and revised manifests each verified 107 paths. [Failed seed probe](../baseline/v8-final/c493a265cb4a25ad8848719b5f7b565b84616b5f/property-initial/8101/) · [Counting probe](../baseline/v8-final/24d8d648b4a63ebe19d35c154f90285c149e0d4d/property/8101/) · [TypeChain incident](V8_SLICE_2_REPORT.md)

The first supplemental run passed the two host scope tests and failed three chain cases before their assertions because the qualification harness imported the wrong fixture setup. The rerun corrected the fixture import and passed all five cases in 14.49 seconds. The evaluation candidate did not change. [First supplemental run](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/supplemental/) ? [Passing rerun](../baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/supplemental-recheck/)

## Original owner decision gate

- Direct the disposition of the elapsed property campaign. The documented elapsed-time test failed by 27,734.071 seconds. The sixteen individual workload receipts meet their per-seed limits and count requirements.
- Provide a compatible, authorized genuine incident cohort or explicitly authorize the adjacent SSH detector investigation and its independent adjudication and calibration. The proposed SSH scope and acceptance impact are recorded separately. [Dataset decision](V8_DATASET_DECISION.md)
- Select the production enrollment and revocation policy before operational activation. The qualified host scoring path uses fixture enrollment only.
- Exact-candidate hosted qualification is pending the local gate and selection of the candidate to submit. The prior deployment and approval sequence remains at the V8 owner gate.
