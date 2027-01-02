# V2 sprint progress

| Sprint | Status |
| --- | --- |
| V0 | APPROVED. Slices 1–3 complete and gate READY. |
| V1 | APPROVED. Final gate READY. All six hosted checks passed for `e185f9e` on PR #1. |
| V2 | APPROVED. Slices 1–4 and the final gate passed. Approval recorded at `731253e`. |
| V3 | APPROVED. Full owner sweep and exact-submission qualification complete. Approval recorded at `v2-V3-approved`. |
| V4 | APPROVED. Slices 1–3 and the final gate passed. Approval recorded at `v2-V4-approved`. |
| V5 | APPROVED. Slices 1–4 and the final gate passed. Approval recorded at `v2-V5-approved`. |
| V6 | APPROVED. Slices 1–4 and the final gate passed. Approval recorded at `v2-V6-approved`. |
| V7 | APPROVED. Local and hosted qualification passed. Approval recorded at `v2-V7-approved`. |
| V8 | APPROVED under the controlled experimental milestone. Approval recorded at `v2-V8-approved`. Genuine operational validation is deferred. |
| V9 | APPROVED AND COMPLETE for the controlled experimental milestone at `v2-V9-experimental-approved`. Original full V9 qualification remains incomplete. |
| V10 | Pending |
| V11 | Pending |
| V12 | Pending |
| V13 | Pending |
| V14 | Pending |
| V15 | Pending |

## V0 Slice 1

- **Done.** Verified the [WSL baseline evidence](../baseline/README.md#verified-ubuntu-wsl-2-baseline). Hardhat passed 7/7 and pytest passed 141/141 in 35.88 seconds. Both exited 0. Python coverage was 82.86% against an 80% threshold. All 107 protected checksums passed and the v1 diff was empty.
- **Next.** Begin Slice 2 in a separate session when instructed.
- **Blockers.** The WSL baseline passed. The evidence records one pytest-counted Starlette deprecation warning and eight SQLite resource warnings outside the summary.

## V0 Slice 2

- **Done.** Verified the ten-case golden snapshot, all three mutation demonstrations, and the [WSL Slice 2 evidence](../baseline/v0-slice2.log). Pytest passed 54 tests with one intentional V2 stub skip in 3.10 seconds and exit 0. V2 coverage was 99% and flag coverage was 100% as reported by pytest.
- **Next.** Execute Slice 3 and the V0 gate.
- **Blockers.** No Slice 2 blocker remains. All 107 frozen checksums match and the protected Git diff is empty.

## V0 Slice 3

- **Done.** Verified gate start and end, each with seven successful checks. Hardhat passed 7/7, pytest v1 passed 141/141 at 82.86% coverage, golden API passed 1/1, and pytest v2 passed 54 with one intentional skip at 98.65% coverage. All three mutation tripwires passed. All 107 hashes matched and the protected Git diff was empty. Both Gitleaks rechecks and pip-audit passed.
- **Next.** Stop at the V0 approval checkpoint. Record approval and create the approval tag only after explicit user approval.
- **Blockers.** None for the V0 gate. The [gate receipts](../baseline/v0-gate/recheck/exit-codes.txt) came from Ubuntu WSL 2. Hosted CI was syntax-checked locally. The V0 coverage matrix remains a stub.

## V0 approval

- **Done.** Recorded explicit V0 approval against gate commit `816a15a` and the existing gate evidence. The approval tag identifies this approval record.
- **Next.** Stop before Sprint V1.
- **Blockers.** None. Windows Git found no tracked content changes and verified all 107 frozen checksums. Repository-local `core.autocrlf=true` keeps Git's comparison consistent across Windows and WSL on the shared checkout.

## V1 Slice 1

- **Done.** Recorded operator confirmation of 14 entry points and their STRIDE analysis. Windows and Ubuntu WSL2 both showed the Hardhat RPC on loopback. Recorded the Windows Solidity editor listeners and loopback Ollama. The matrix tests passed 5/5 in the verified WSL environment, including four blank-field failures and successful regeneration after each restoration.
- **Next.** Implement the typed event and v1 adapter, pin dependencies, and run the V1 gate.
- **Blockers.** Windows Firewall reachability was unverified. Future control sprint assignments are proposed.

## V1 Slice 2

- **Done.** Added the typed SecurityEvent, read-only v1 adapter, Linux Python and npm locks, and CI audit configuration. Slice 2 passed 45 tests at 100% statement coverage for the schema and adapter. Both WSL2 gate runs passed all seven checks. Gate end recorded Hardhat 7/7, v1 pytest 141/141 at 82.86%, golden API 1/1, and v2 pytest 104 passes with one existing skip. All 107 protected checksums matched and the frozen v1 Git diff was empty. The gate receipts are in `baseline/v1-gate-start` and `baseline/v1-gate-end` inside the verified WSL workspace.
- **Next.** Stop at the V1 gate. Review real audit receipts before clearing the gate. [Manual WSL2 audit commands](V1_EVENTS_AND_DEPENDENCIES.md#manual-audit-commands).
- **Blockers.** The network-dependent `pip-audit` and `npm audit` require manual execution. Windows Firewall reachability for the identified editor listeners remains unverified.

## V1 dependency audit follow-up

- **Done.** Reviewed both operator receipts. Python audit exited 0 with no findings. npm audit exited 1 with 16 high, four moderate, and eight low findings. Updated the V2 lock offline to ethers 6.18.0, Undici 7.30.5, and ws 8.23.1. The Hardhat and toolbox direct versions and the Python lock are unchanged. Verified the new test harness with the existing baseline packages. All 107 protected checksums matched and the frozen v1 Git diff was empty.
- **Next.** Run the [npm-only recheck and changed-dependency regression](V1_EVENTS_AND_DEPENDENCIES.md#pending-npm-recheck-and-regression) in Ubuntu WSL2. Retain the prior cumulative results for their frozen dependency set. Evaluate the new receipts and remaining advisory before finalizing the V1 gate.
- **Blockers.** Offline installation could not retrieve the new ws tarball. The npm recheck and changed-dependency runtime tests require manual execution. No compatible Zod remediation was verified, and any exception requires explicit owner approval under the recorded policy.

## V1 npm recheck decision

- **Done.** Verified the recheck JSON and receipts against the checked-in V2 npm manifest and lock. npm installation exited 0, transport passed 1/1, and Hardhat passed 7/7. npm audit exited 1 with 13 high findings, all attributable to GHSA-mrhx-c7xc-m3w5, plus 8 low and 4 moderate findings. Reused the valid Python audit and cumulative regression evidence.
- **Next.** Retest when a supported fix is available or obtain an explicit repository-owner release decision under the documented exception process. [Dependency decision record](V1_EVENTS_AND_DEPENDENCIES.md#npm-recheck-and-decision).
- **Blockers.** No compatible Zod patch was found in the inspected registry metadata. The npm audit remains failing, and the V1 gate remains open.

## V1 live registry confirmation

- **Done.** Recorded the operator's December 28 live npm registry check. Hardhat 3.25.0 and the latest relevant plugins still require Zod `^3.23.8`, and Zod 3.25.76 remains the latest Zod 3 release. The audited lock, receipts, and passing implementation and regression results were retained. [Dependency evidence](V1_EVENTS_AND_DEPENDENCIES.md#npm-recheck-and-decision).
- **Next.** Hold later sprint work under the sequential approval rule. When a supported fix is available, update only the V2 lock, run the npm audit and affected regression checks, and re-gate before requesting explicit V1 approval.
- **Blockers.** GHSA-mrhx-c7xc-m3w5 still fails the npm gate. No additional independent implementation task remains in the authorized V1 scope. Any separate parallel deliverable requires explicit owner scope. January 10, 2027 remains the remediation deadline.

## V1 isolated toolchain experiment

- **Done.** Resolved two candidate locks offline in a temporary WSL2 workspace without installing packages. The 130-package minimal Hardhat lock still included Hardhat 3.18.0 and affected Zod 3.25.76. The 10-package standalone ethers, Undici, and ws lock excluded Zod and Hardhat. The existing audit and regression receipts were retained.
- **Next.** Keep the current gate open. Qualify a supported Hardhat fix against the frozen regression when available. An alternate execution path requires explicit owner approval for a parity-verified replacement of the Hardhat-specific regression runner, with all runnable dependencies audited and the frozen sources retained.
- **Blockers.** The standalone lock cannot execute the frozen regression because the test imports Hardhat and the cumulative runner invokes its CLI. Moving the existing Hardhat runner outside audit coverage would leave GHSA-mrhx-c7xc-m3w5 in a required execution path.

## V1 Zod override qualification

- **Done.** Reviewed the isolated override receipts. The unchanged Hardhat configuration compiled with solc 0.8.19, the frozen contract tests passed 7/7, transport passed 1/1, and all 107 protected checksums matched before and after. The operator reported experimental npm audit exit 0 with no high or critical findings. [Receipts](../baseline/v1-audit/zod-compat.J49UIh/exit-codes.txt).
- **Next.** Keep the V1 gate open. A future candidate must preserve Hardhat's field-level validation for invalid inputs and pass the required audit and final gate.
- **Blockers.** The Zod runtime probe passed 2/3. Hardhat's validation helper raised a TypeError for invalid input under the Zod 4.6.6 override. Approval patch generation was skipped and the checked-in lock is unchanged.

## V1 qualified Zod compatibility adoption

- **Done.** Applied the owner-authorized candidate byte-for-byte. npm audit passed with 9 low, 6 moderate, 0 high, and 0 critical findings. Python audit passed. Both Hardhat compatibility suites passed 3/3, including invalid-input rejection and the custom field error. The [local re-gate](../baseline/v1-audit/v1-final-regate.fKbgsb/gate-end.log) passed all seven checks, including Hardhat 7/7, v1 pytest 141/141, the golden API check, and v2 pytest 104 passes with one existing skip at 99.21% coverage. All 14 matrix rows and 107 protected checksums verified, and the frozen Git diff was empty after adoption.
- **Next.** Verify all required hosted CI checks against the exact adoption commit, including the frozen legacy workflow if branch protection requires it. After the hosted checks pass, stop for explicit V1 approval.
- **Blockers.** The adopted commit needs hosted CI evidence. The frozen legacy workflow still uses its original dependency lock. The original V1 gate and high/critical thresholds remain in force.

## V1 hosted CI follow-up

- **Done.** PR #1 reported passing V0 security and V1 coverage and dependency audits. The additive regression job now requests tags explicitly and checks for `refs/tags/v1-frozen` before workspace preparation. Local preparation verified the pinned commit and restored all 107 protected files. In WSL2, Node 22.22.1 loaded GNU/Linux EDR 0.22.0. The verified staging helper and audited V2 lock both retain Linux EDR and make Windows EDR optional. [Targeted preflight](../baseline/v1-audit/hosted-ci-preflight.RkGUQO/).
- **Next.** Update PR #1 and record all required hosted checks on the new commit. For legacy CI repairs, obtain one explicit owner authorization covering the frozen workflow's Node and npm setup and the frozen Python lint fixes. Preserve the existing lint rules, tests, and security thresholds.
- **Blockers.** The frozen legacy workflow uses Node 20 and runs `npm ci` against a lock with a mandatory Windows EDR package. Its Python test job depends on lint. The legacy flake8 arguments produced 41 diagnostics across 22 files on the checksum-verified frozen WSL2 tree with flake8 7.5.0, including F821 at `chainforensics/simulator/service.py:74:63`. The logger uses `exc` after the exception handler. [Frozen lint output](../baseline/v1-audit/hosted-ci-preflight.RkGUQO/legacy-flake8.log).

## V1 authorized legacy corrections

- **Done.** Applied the authorized 23-file revision and recorded original and corrected checksums without moving `v1-frozen` or changing its manifest. The other 84 protected files matched exactly. Legacy flake8 and compile passed with the audited Linux setup and Node 22.22.1. Both isolated lanes passed the seven cumulative checks. The corrected Python lane also passed the four targeted correction tests, with 108 passes, one existing skip, and 99.21% V2 coverage. [Checksum and scope record](V1_BASELINE_REVISION.md) and [WSL receipts](../baseline/v1-audit/authorized-corrections.5zpNdN/).
- **Next.** Update PR #1 and verify required hosted checks on the exact correction commit. Keep both baseline lanes in the required cumulative regression.
- **Blockers.** Hosted CI for the correction commit remains pending. The exact audited locks, security thresholds, and explicit V1 approval checkpoint remain in force.

## V1 final Gate Report — READY and APPROVED

- **Scope.** Confirmed attack surface and STRIDE inventory, validated SecurityEvent and read-only adapter, audited dependency locks, Zod compatibility patch, and authorized legacy CI corrections.
- **Tests.** V1 passed 1 unit, 5 integration, and 44 negative checks. Four corrected-baseline regression tests, six Zod compatibility tests, and one transport test passed. No property tests ran.
- **Cumulative regression.** Both baseline lanes passed all seven checks, including Hardhat 7/7, v1 pytest 141/141, and golden API 1/1. The original and corrected V2 Python suites passed 104 and 108 tests respectively, each with the existing HashProvider skip.
- **Integrity and coverage.** Both 107-file manifests verified. The original tag and original manifest were preserved. Only 23 authorized protected paths differ from the freeze, leaving 84 original entries unchanged. V2 Python coverage was 99.21% against an 85% target. All 14 coverage matrix rows verified.
- **Defects and audits.** Corrected Linux Node/EDR setup, legacy lint and startup defects, and Zod field-level validation. Python audit passed. npm reported 0 high and 0 critical findings, with 9 low and 6 moderate findings.
- **Hosted CI.** PR #1 reported all six checks completed successfully for `e185f9e86dddae92002d664c8ab7494122f390a7`. The [commit-bound GitHub receipt](../baseline/v1-hosted-ci.json) records the head SHA and individual job URLs.
- **Verdict.** READY and APPROVED by explicit owner approval. No mandatory gate items remain.

## V1 approval

- **Done.** Recorded the explicit V1 approval against the hosted-verified correction commit and the retained local gate and audit evidence. The `v2-V1-approved` tag identifies this approval record.
- **Next.** Stop before Sprint V2.
- **Blockers.** None for Sprint V1.

## V2 Slice 1

- **Done.** Qualified canonical evidence bytes, framed SHA-512, dual hashing, SQLite chain storage, Merkle proofs, read-only legacy verification, the Python verifier, and the hashing rule. The 72 focused tests passed with 93.97% coverage across the six new modules. The 16 corrected Hypothesis tests passed with 1,600 passing examples, 122 invalid generation attempts, and zero capability skips. All five algorithms ran. Both 107-file baselines verified, the test dependency audit exited 0 with no known vulnerabilities, and both affected workflows passed local YAML and Bash syntax checks. Verified Node 22.22.1, Hardhat 3.18.0 and the exact installed Zod compatibility patch. [Focused tests and coverage](../baseline/v2-slice1.vghjMm/pytest.log), [property statistics](../baseline/v2-slice1.s37qIo/pytest.log), [audit](../baseline/v2-slice1.dUQykn/pip-audit.log).
- **Next.** Present the Slice 2 design for explicit owner approval before contract implementation. The property replay reused the owner-run, hash-pinned dependency overlay. A fresh run uses `bash '/mnt/d/project copy/ChainForensics/scripts_v2/qualify_v2_slice1.sh' --online` and prints its receipt directory under `baseline/v2-slice1.*`.
- **Blockers.** Slice 1 qualification is complete. The first online run reached the dependency audit but 15 properties stopped at Hypothesis's fixture-scope health check. The corrected run used a module-scoped immutable provider and kept all health checks enabled. [Initial exit codes](../baseline/v2-slice1.dUQykn/exit-codes.txt), [corrected exit codes](../baseline/v2-slice1.s37qIo/exit-codes.txt).

## V2 Slice 2 design checkpoint

- **Done.** Recorded the Slice 1 qualification at `89ead4c`. Proposed the full-width digest ABI, event and batch compare-and-set state transitions, role separation, and proof boundary. [Ledger ADR](ADR-V2-002-LEDGER-DIGEST-LAYOUT.md), [verification ADR](ADR-V2-003-ON-CHAIN-VERIFICATION.md).
- **Next.** Implement `ForensicLedgerV2.sol` after explicit approval of the proposed design.
- **Blockers.** Owner approval of the contract design is pending.

## V2 Slice 2

- **Done.** Recorded explicit owner approval of `9e8714a` and implemented the additive ledger under the approved ADRs. The existing audited Hardhat 3.18.0 installation with Node 22.22.1 and the verified Zod patch compiled the contract with solc 0.8.19.
- **Next.** Qualify the contract's state transitions, revert paths, Merkle parity and gas measurements in Slice 3.
- **Blockers.** Contract behavioral qualification is pending Slice 3.

## V2 Slice 3

- **Done.** Eight Hardhat cases passed, covering every custom error, role and pause changes, both widths, full head ordering, and state-change events. Generated 56 native inclusion proofs directly from Python for 12 batch trees and checked each valid proof and wrong leaf in Solidity. The oversized-leaf test used a gas limit within the local EDR cap. [Hardhat receipt](../baseline/v2-slice3.PzRt61/hardhat.log), [gas snapshot](../baseline/v2-slice3.PzRt61/gas.json).
- **Next.** Build and qualify the Python queue, public verification, reconciler and migration.
- **Blockers.** The remaining gate requires Slice 4, cumulative regression and hosted CI.

## V2 Slice 4

- **Done.** Added a durable FIFO writer with Web3 receipt validation, a read-only reconciler, a flag-gated verification API and CLI, and transactional SQLite migration and rollback. Twenty-five focused tests passed at 88.55% coverage for seven Slice 4 modules, including the live loopback ledger. Fixed Web3 event tuple decoding and verified stored V1 data survives migration and rollback. [Integration and coverage](../baseline/v2-slice4.uLJQND/pytest.log).
- **Next.** Run cumulative checks against both baselines, final security audits and mandatory hosted CI.
- **Blockers.** Final gate evidence and explicit Sprint V2 approval are pending.

## V2 final gate

- **Done.** Qualified submission `159cf58f81a8a8ba6a9faef130a7568b730c510c` against both 107-file baselines. The corrected flag tests, both cumulative lanes, the redacted secret scans, all dependency audits and all seven hosted checks passed. [Gate report](V2_GATE_REPORT.md).
- **Next.** Stop for explicit Sprint V2 approval.
- **Blockers.** None for qualification. Owner approval of Sprint V2 is pending.

## V2 approval

- **Done.** Recorded the owner's explicit `APPROVED V2` against gate commit `a737653` and qualified submission `159cf58f81a8a8ba6a9faef130a7568b730c510c`. The `v2-V2-approved` tag identifies this approval record.
- **Next.** Start Sprint V3 Slice 1 after verifying the approval reference and qualified Ubuntu WSL2 environment.
- **Blockers.** None for Sprint V2 approval.

## V3 Slice 1

- **Done.** Implemented four logging strategies, an additive SQLite WAL and batch membership, and restart recovery through the qualified writer. The affected regression passed 151 tests. The focused qualification passed 10 tests with 95.86% logging-module coverage, including all strategies on the approved local ledger. [Receipt](../baseline/v3-slice1/qualification.md).
- **Next.** Build the reproducible workload and measurement harness.
- **Blockers.** None for Slice 1. Merkle roots under the approved ledger require the member event anchors first, which adds one root transaction per batch.

## V3 Slice 2

- **Done.** Added seeded workloads, a logical-clock simulation, measurement against isolated Hardhat receipts, timing and cost metrics, and replica-only fault checks through the existing reconciler. The three focused tests passed in Ubuntu WSL2 in 2.79 seconds.
- **Next.** Add the resumable sweep, statistics, visualizations and bounded smoke qualification.
- **Blockers.** Full parameter-sweep observations and confidence intervals require the owner run.

## V3 Slice 3

- **Done.** Added a resumable full sweep, an explicitly simulated asynchronous reference, CSV and SVG regeneration, and cost/window Pareto classification. The three focused WSL2 tests passed. The bounded smoke completed all 30 planned runs with zero incomplete runs and generated 12 figures. [Smoke status](../baseline/v3-smoke/sweep-status.json).
- **Next.** Record the independent hash cost and anchoring measurements and prepare the gate report.
- **Blockers.** Full sweeps are owner-run. The command and receipt paths are in the [research method](V3_RESEARCH_METHOD.md#owner-full-sweep).

## V3 Slice 4

- **Done.** Measured five available hash algorithms and dual hashing on the qualified WSL2 environment. Captured 44 actual V2 anchor receipts, fixed-slot storage observations and the mitigation comparison. The focused hash-study test passed. [Benchmark receipts](../baseline/v3-hash/benchmark.json) · [ADR](ADR-V2-004-LOGGING-AND-SHA512.md).
- **Next.** Record cumulative local qualification and outstanding final gate evidence.
- **Blockers.** Full-sweep observations and confidence intervals await the owner. The theory table marks unsourced strength estimates `TODO-VERIFY`.

## V3 gate checkpoint

- **Done.** Passed both cumulative baseline lanes and both offline secret scans at `d71ab6a`. Recorded smoke and benchmark receipts and verified regenerated outputs byte-for-byte. [Gate report](V3_GATE_REPORT.md).
- **Next.** Review the owner's ten-seed full sweep, bind fresh audit and hosted results to the exact submission, and re-gate.
- **Blockers.** The owner full-run receipts, fresh dependency audit and hosted check results are pending. Sprint V3 approval follows a READY gate.

## V3 full research results

- **Done.** Validated all 660 planned receipts for seeds 1001–1010 at `4f3f76c`. Completed final CSVs, ten-seed confidence intervals, the Pareto frontier and figures. Updated the SHA-512 ADR with the measured results. [Full-run status](../baseline/v3-full-run/sweep-status.json) · [ADR](ADR-V2-004-LOGGING-AND-SHA512.md).
- **Next.** Stop at the approval checkpoint. All seven hosted checks passed for PR #3 at `55c19f1`. The four exact-submission audits passed, and both secret scans found zero unresolved findings. [Gate report](V3_GATE_REPORT.md).
- **Blockers.** None for qualification. Explicit Sprint V3 owner approval is pending. SHA-512 is the default.

## V3 approval

- **Done.** Recorded the owner’s explicit `APPROVED V3` against Gate Report commit `2b1a8da` and qualified submission `55c19f1e30b63b952f4bd234d83cb280faa0bb2f` on PR #3. The `v2-V3-approved` tag identifies this approval record.
- **Next.** Stop at Sprint V3 approval.
- **Blockers.** None for Sprint V3 approval.

## V4 Slice 1 design checkpoint

- **Done.** Verified the V0–V3 approvals, seven exact-submission hosted results, four audit exits, both protected baselines and the SHA-512 default. Recorded the proposed route inventory, gateway verdicts, authentication and failure policy. [Design](V4_GATEWAY_DESIGN.md) · [Failure ADR](ADR-V2-005-GATEWAY-FAILURE.md).
- **Next.** Begin Slice 2 after explicit owner approval of the rule table and authentication design.
- **Blockers.** Owner design approval is pending. Live use of the recorded qualified Ubuntu WSL2 environment remains pending from this Windows session.

## V4 Slice 1 approval

- **Done.** Owner explicitly approved the rule table, authentication design and outage ADR at `c7e28d9`. The qualified Ubuntu WSL2 environment is available.
- **Next.** Implement and qualify Slices 2 and 3, then bind cumulative, audit and hosted evidence to the final submission SHA.
- **Blockers.** Final qualification remains pending.

## V4 Slices 2 and 3

- **Done.** Added the separate TLS-facing gateway and loopback API launcher, signed browser and API credentials, authenticated HTTP and loopback streaming, bounded request policy, and the existing evidence sink integration. Focused loopback tests and the local ledger handoff passed. [Operations](V4_GATEWAY_OPERATIONS.md).
- **Next.** Bind final cumulative, audit and hosted receipts to the V4 submission SHA and publish the Gate Report.
- **Blockers.** Final qualification is in progress.

## V4 final gate

- **Done.** Qualified `3ca8d75cee7cab5ebed27af0bce182dbf8f7a64a` on PR #4. Both baseline lanes, the focused gateway and ledger checks, the V1 golden and dashboard qualification, all four audits, both secret scans and seven hosted checks passed. [Gate Report](V4_GATE_REPORT.md).
- **Next.** Stop for explicit Sprint V4 approval.
- **Blockers.** Owner approval is pending.

## V4 approval

- **Done.** Recorded the owner’s explicit `APPROVED V4` against Gate Report commit `673a51625e2dde41281e3c969a15aeb0ab653a41` and qualified submission `3ca8d75cee7cab5ebed27af0bce182dbf8f7a64a` on PR #4. The annotated `v2-V4-approved` tag identifies this approval record. [Gate Report](V4_GATE_REPORT.md).
- **Next.** Stop at Sprint V4 approval. For future qualification, configure a disposable database before importing the application, then verify the resolved database target before issuing any request that can write. A misspelled environment key in the first V4 golden run selected the local `chainforensics.db` and created synthetic incident `246`. Record any cleanup as a separate, owner-authorized operation.
- **Blockers.** None for Sprint V4 approval.

## V5 final gate

- **Done.** Qualified Slices 1–4 on exact submission `d64f60af048e85236fb7d4cbb1d0eb8ad3c1b399`. The owner completed Telegram setup and measurement. [V5 Gate Report](V5_GATE_REPORT.md)
- **Next.** Stop for explicit Sprint V5 approval.
- **Blockers.** Owner approval is pending.

## V5 approval

- **Done.** Recorded the owner’s explicit `APPROVED V5` against Gate Report commit `f34682748eb580ece3ddbacec6c40ec9a01a1cd2` and qualified submission `d64f60af048e85236fb7d4cbb1d0eb8ad3c1b399` on PR #5. The annotated tag `v2-V5-approved` identifies this approval record. [V5 Gate Report](V5_GATE_REPORT.md)
- **Qualification scope.** WSL CICIDS2017 replay used a separate, hash-pinned and audited scikit-learn 1.9.1 environment. Optional packet capture and desktop notifications were qualified with isolated adapter fixtures. Live packet capture and desktop display remain outside that qualification. The redacted owner Telegram receipt records one API acknowledgment at 799.667 ms. [Monitoring operations](V5_MONITORING.md) · [Telegram receipt](../baseline/v5-qualification/d64f60a/owner-telegram.json)
- **Next.** Stop at Sprint V5 approval.

## V6 Slices 1–4

- **Done.** Verified V0–V5 approval tags and the V5 qualification receipts. Added the confirmation-pinned watcher, ledger and operator rules, user address policies, and explainable lookalike detection.
- **Next.** Qualify the exact candidate through the local and hosted gates. [Operations](V6_WALLET_OPERATIONS.md).
- **Blockers.** Final qualification and owner approval are pending. [Gate Report](V6_GATE_REPORT.md).

## V6 final gate

- **Done.** Qualified Slices 1–4 on `14af7bcd0a32f330424f17b16c66b7df2fc5c73d`. Both protected baseline lanes and all seven hosted checks passed. [Gate Report](V6_GATE_REPORT.md)
- **Next.** Stop at the explicit V6 owner approval checkpoint.
- **Blockers.** Owner approval is pending.

## V6 approval

- **Done.** Recorded the owner's explicit `APPROVED V6` against Gate Report commit `a71f6d794133765e3d682780d4259d337aacde08` and qualified submission `14af7bcd0a32f330424f17b16c66b7df2fc5c73d` on PR #6. The annotated tag `v2-V6-approved` identifies this approval record. [V6 Gate Report](V6_GATE_REPORT.md)
- **Qualification.** 111 focused tests passed at 87.48% statement coverage. Disposable Hardhat runs exercised reorganization recovery, process restart, RPC recovery, evidence anchoring and authenticated alert delivery. Deterministic token, approval, drain and lookalike fixtures used synthetic observations. Both protected baseline lanes passed. The V2 Hardhat and dependency audit receipts were reused after verifying identical inputs. [Qualification receipts](../baseline/v6-qualification/14af7bcd0a32f330424f17b16c66b7df2fc5c73d/)
- **Coverage boundary.** V6 monitors confirmed activity for explicitly configured wallets and contracts under standard RPC visibility, with bounded reorganization recovery. Pending or dropped transactions, untraced internal activity and unsupported assets fall outside that coverage. Prevention belongs to V9. The default-off `V2_WALLET_WATCH` flag uses the existing SHA-512 evidence pipeline, V4 gateway authentication and V5 alerts. [Wallet monitoring operations](V6_WALLET_OPERATIONS.md)
- **Next.** Stop at Sprint V6 approval.
- **Blockers.** None for Sprint V6 approval.

## V7 Slice 1

- **Done.** Verified the V0–V6 approval tags and recorded qualification evidence. Proposed the campaign rule, evidence-based entity linking, independent sentinel, protected coverage API and qualification protocol. [Correlation design](V7_CORRELATION_DESIGN.md) · [Health design](V7_HEALTH_DESIGN.md) · [Measurement plan](V7_MEASUREMENT_PLAN.md)
- **Next.** Record the architecture and entity-linking decision and the separate measurement methodology and threshold decision. One owner response can approve both.
- **Blockers.** Slices 2–4 and final qualification measurements are pending explicit owner approvals. Proposed thresholds are not measured results.

## V7 architecture and measurement approvals

- **Done.** The owner explicitly approved the architecture and evidence-based entity-linking policy and separately approved the measurement methodology and thresholds at planning commit `042e69f25af17d950cb876b2321f6b4391afd7b9`.
- **Next.** Implement Slices 2–4 and qualify three runs of 60 positive and 100 negative scenarios each, plus isolated component-failure trials. Required thresholds are at least 95% recall, at most 1% false campaigns, at most 2 seconds p95 time-to-correlate, and at most 10 seconds p95 and 12 seconds maximum blind-spot latency to independent sink acknowledgment. [Approved measurement plan](V7_MEASUREMENT_PLAN.md)
- **Blockers.** None at the Slice 1 approval checkpoint.

## V7 Slice 2

- **Done.** Added the durable campaign engine, attested entity links and V5 campaign thread integration.
- **Next.** Add isolated health monitoring and extend focused qualification through the integrated launchers.
- **Blockers.** Final integrated qualification is pending.

## V7 Slice 3

- **Done.** Added the separately runnable sentinel, component heartbeats, durable emergency delivery state and independent V2 evidence handoff. The combined focused sentinel, campaign, SQL and V5 compatibility run passed all 33 tests.
- **Next.** Connect the protected coverage view and qualify real isolated component failures.
- **Blockers.** Integrated failure and performance qualification remains pending.

## V7 Slice 4

- **Done.** Added the authenticated coverage API and its static matrix and live status views. The coverage, health, correlation and safety checks passed all 26 focused tests.
- **Next.** Collect the approved measurements and run the final qualification gates.
- **Blockers.** Independent component failure trials, measurements and exact-commit qualification remain pending.

## V7 qualification recovery

- **Done.** Recovered the completed `9482dfd` receipts. Campaign qualification passed with 180 of 180 matches, zero false campaigns in 300 negative scenarios, 120 equivalent replays and 9.898099 ms p95. The first corrected sentinel run reached the timed actions, but three upstream recovery checks failed and left nine required observations missing. [Campaign receipt](../baseline/v7-qualification/9482dfd800ea2611b6a5400c1b3507e4f7d188f2/campaign/campaign-summary.json) · [Failed health gate](../baseline/v7-qualification/9482dfd800ea2611b6a5400c1b3507e4f7d188f2/failures/summary.json)
- **Next.** Qualify the recovery harness with paced HTTP probes and a sentinel loopback sink readiness check, then verify the focused, cumulative, security and hosted gates.
- **Blockers.** The failed run is preserved. Final qualification requires a passing candidate and all expected sink receipts.

## V7 final gate

- **Done.** Qualified `f38c5159131520971188ec28c7e162e3c4c4f0ee` on PR #7. All 138 independent notifications and recoveries passed, with 8.665 seconds p95 and 8.749 seconds maximum. Both cumulative lanes, both protected manifests, all security gates and all seven hosted checks passed. [Gate report](V7_GATE_REPORT.md)
- **Next.** Stop at the explicit V7 owner approval checkpoint. [Exact candidate receipts](../baseline/v7-qualification/f38c5159131520971188ec28c7e162e3c4c4f0ee/)
- **Blockers.** Owner approval is pending.

## V7 owner approval

- **Done.** Recorded explicit owner approval for qualified candidate `f38c5159131520971188ec28c7e162e3c4c4f0ee` on PR #7 and qualification record `f471de4f6826828945447ece861a25d9ff883100`. The annotated tag `v2-V7-approved` identifies this approval. [V7 Gate Report](V7_GATE_REPORT.md)
- **Verification.** All seven hosted checks, the approved measurement thresholds, all 138 independent notifications and recoveries, all 120 deterministic replays, both cumulative lanes and the protected manifests passed. Receipt input comparisons verified the reuse. The V7 flags default to `off`.
- **Next.** Stop at Sprint V7 approval. PR #7 remains open at the qualified implementation commit, consistent with the preceding sprint PRs.

## V8 architecture checkpoint

- **Done.** Verified the V7 implementation, qualification and approval identities and the annotated tag. Recorded the proposed V8 architecture and qualification budgets at approval commit `ce3c649079985f5a0aa3cb68c20411f1e72d6193`. [V8 proposal](V8_ARCHITECTURE_PROPOSAL.md)
- **Next.** Obtain explicit owner approval, then revalidate the checkpoint and identify the exact Slice 1 implementation and focused test files. No V8 implementation or qualification has started.
- **Blockers.** Architecture approval and authorized incident data are pending. Recovery observation predicates and the host-tamper evidence source require owner decisions as described in the proposal.

## V8 Slice 1 conditional owner approval

- **Done.** Recorded explicit Slice 1 authorization and its conditions. Reverified the V7 commit chain and annotated tag. The existing preparation helper reconstructed both sets of 107 checksum-verified protected files in isolated directories. Git reported an empty protected-path and manifest diff against `v2-V7-approved`. Opened both authorized local databases read-only and collected aggregate provenance and input availability with no row data exported.
- **Next.** Add `cf_v2/threat_score.py` for the formula and class table, `cf_v2/threat_projection.py` for journal projection and additive SQLite scoring revisions, and wire the optional authenticated V2 view in `cf_v2/gateway/app.py` and `cf_v2/gateway/launch.py`. Validate that the flag requires that launcher in `cf_v2/__main__.py`. Add `tests_v2/test_v8_threat_score.py` and `tests_v2/test_v8_threat_projection.py`. Run the V8 focused tests with existing flags, gateway, V7 correlation, and hashing-rule checks. Record the Slice 1 report in `docs_v2/V8_SLICE_1_REPORT.md`, then create the Slice 1 commit.
- **Blockers.** No genuine cohort established by initial aggregates. Host-tamper producer and live recovery predicates are gated. No V8 tests or qualification processes are active.

- **Focused test checkpoint.** First combined run exited 1 with 124 passes and one failure. The read-only authorization assertion used the fixture's default token with both `read` and `operate` scopes. The route correctly authorized that token. The assertion now supplies an explicit `read`-only token. Rerun the same focused selection and retain the result in the Slice 1 report.

## V8 Slice 1 completion

- **Done.** Implemented `v8.threat.v1` with default-off authenticated projection, append-only scoring revisions, recurrence, and optional attested V7 campaign evidence. The focused run passed 130 tests at 91.71% coverage of new and changed statements. Both isolated manifests verified all 107 checksums and the V7 protected-path diff was empty. [Slice 1 report](V8_SLICE_1_REPORT.md)
- **Next.** Stop for owner review of the exact initial recovery classes, sensor coverage, live predicates and concrete host-integrity producer policy. The score remains on the approved weights and levels.
- **Blockers.** Real-incident profiling needs an authorized cohort with verified provenance or an explicit owner amendment. Recovery implementation and V8 qualification require later slices and their approval gates.

## V8 Slice 2 conditional owner authorization

- **Done.** Owner accepted scoring at `94cde0a24b392b8099fc868f5b8b93e106e791af`, the existing formula and lack of a minimum override, and the aggregate findings for 258 local rows. Reverified that exact commit and its V7 approval parent. The tracked and staged diffs were empty. Both isolated manifests again matched 107 checksums and the protected-path diff was empty. Confirmed the existing project Python environment, pinned Hardhat and local Solidity 0.8.19 compiler, read-only V1 event lookup, and V2 digest and audit patterns.
- **Next.** Implement `cf_v2/recovery_evidence.py` for enrolled signed input and predicates, `cf_v2/recovery_verifier.py` for persisted attempts, scheduling, evidence and eligibility, `cf_v2/host_integrity.py` for fixture-only host policy, and `contracts_v2/RecoveryRegistryV2.sol` for the companion registry. Focused coverage uses `tests_v2/test_v8_recovery_evidence.py`, `tests_v2/test_v8_recovery_verifier.py`, `test_v2/RecoveryRegistryV2.test.js`, the frozen V1 recovery tests, and the committed Slice 1 suite. Document the interfaces, timing and dataset candidates in `docs_v2/V8_SLICE_2_REPORT.md`. Preserve Slice 1 receipts in `baseline/v8-slice1/` and Slice 2 receipts in `baseline/v8-slice2/`.
- **Blockers.** The authorized real-incident cohort is still open. Real deployment enrollment of recovery and host-integrity producers is pending. The two approved recovery classes will use fixtures for qualification. Prior timing and predicates remain in force, with rejected-activity semantics evaluated before enabling a live predicate. Broadcasting awaits Slice 3. No Slice 2 qualification processes are active.

## V8 Slice 2 completion

- **Done.** Implemented the additive durable verifier for the two authorized RPC classes, authenticated evidence policy, a separately gated host-integrity fixture, and the companion V2 registry. Final results were 177 focused and regression passes, one separate wall-clock pass and three isolated registry passes. The first registry invocation regenerated three protected type files. Restored them from verified bytes and passed the registry lane with generation disabled. Both 107-file baselines and the protected diff passed. [Slice 2 report](V8_SLICE_2_REPORT.md)
- **Next.** Stop at explicit Slice 3 authorization. Review actual recovery producer enrollment, the treatment of rejected-only RPC authentication observations, and the genuine-data candidates before any operational use or import.
- **Blockers.** Live recovery and host-integrity enrollment, real incident distribution analysis, transactional broadcasting and final V8 qualification remain open. [Slice 1 receipts](../baseline/v8-slice1/) · [Slice 2 receipts](../baseline/v8-slice2/)

## V8 Slice 3 owner authorization

- **Done.** Owner accepted Slice 2 at `c3b17013fb3fcceed83c83253933705564f05089`, retained the conservative rejected-only authentication rule, and authorized Slice 3 only. Verified HEAD, the V7 approval tag and commit chain, an empty tracked and staged diff, and 205 pre-existing untracked entries. Both isolated baselines verified 107 checksums and the protected-path and manifest diff was empty. Verified the existing witnessed candidate, synchronous SQLite boundary, evidence authorizations, registry ABI, gateway authorization and pinned Web3 transport conventions. Retain the TypeChain incident record and use no-TypeChain for all Slice 3 contract commands.
- **Next.** Add `cf_v2/recovery_migration.py`, `cf_v2/recovery_outbox.py`, `cf_v2/recovery_transport.py` and `cf_v2/recovery_api.py`. Add the schema initialization in `cf_v2/recovery_verifier.py` and integrate the view and workers through `cf_v2/gateway/app.py` and `cf_v2/gateway/launch.py`. Set the V2 Hardhat configuration to disable TypeChain and use the explicit CLI flag in qualification. Add `tests_v2/test_v8_recovery_outbox.py`, `tests_v2/test_v8_recovery_api_migration.py`, and `integration_v2/test_v8_recovery_local.py`. Preserve focused receipts under `baseline/v8-slice3/`. Record the dataset mapping, enrollment and implementation results in `docs_v2/V8_SLICE_3_REPORT.md` and update `REPO_MAP.md`.
- **Blockers.** CTU Hornet 65 Niner v1 is conditionally accepted as a candidate. Owner approval of the bounded mapping is required before import and scoring. Live recovery and host-integrity enrollment remain open. Final V8 qualification awaits separate owner authorization.

- **Implementation checkpoint.** Added the no-TypeChain build setting, outbox and migration triggers, canonical Web3 transport, and scoped recovery view. Added the V2 entry point guard in `cf_v2/__main__.py` to require the protected launcher when recovery status is enabled. The initial Python run failed a fixture whose temporary enrollment expired before the 60-second replacement boundary. The first combined local-chain run passed functional assertions and fell below the 85% statement gate at 84.73%. A later migration fixture tried to create older records with the new verifier after removing its schema. Corrected the fixture to create those records before emulating the old schema, and kept all three receipts. Next collect `baseline/v8-slice3/verified/`, then verify both protected lanes and commit the reviewed inventory.

## V8 Slice 3 completion

- **Done.** The transactional outbox, signed identity and canonical receipt reconciliation, scoped recovery API, and additive migration and verified hold-on-restore backup passed the focused qualification. The Python result was 196 passes, one separately qualified wall-clock skip, and 86.49% statement coverage across the new core modules. The no-TypeChain contract lane passed three tests. Both negative outcomes had zero application submissions and zero successful canonical registry writes. Both 107-file protected lanes passed. [Slice 3 report](V8_SLICE_3_REPORT.md)
- **Next.** Stop for owner review of Slice 3, the CTU Hornet 65 Niner mapping and authorization for final qualification. Preserve all approved final budgets and acceptance thresholds.
- **Blockers.** The approved real-incident analysis and actual host-integrity and recovery enrollments are still open. The final property, measured timing, local-chain, cumulative, security and hosted qualification gates remain pending.

## V8 conditional final qualification authorization

- **Done.** Verified owner-accepted Slice 3 implementation `495478b3722657851324abd36656b7ed27b2d48a`, documentation-only HEAD `da9ea605c4be1751870321a306f692e2770e4e65`, and V7 approval `ce3c649079985f5a0aa3cb68c20411f1e72d6193` and its annotated tag. No tracked or staged changes. Preserve 205 existing untracked entries. Reconstructed both 107-path protected baselines and checked the protected diff. Verified receipt presence and recorded outcomes for the prior focused lanes. Preserve the Slice 2 TypeChain incident record and disable TypeChain on all V2 builds.
- **Next.** Add fixture-only journal integration in `cf_v2/threat_projection.py` and `cf_v2/host_integrity.py`, with `tests_v2/test_v8_host_projection.py`. Use optional constructor injection of an enrolled host authority, one schema-versioned atomic journal envelope with four independently signed records, deterministic incident identity, and the existing append-only score view. No launcher wiring for a production authority. Add `scripts_v2/v8_stateful.py` for fixed-seed state-machine qualification, extend `integration_v2/test_v8_recovery_local.py` for the 12-attempt wall-clock lane, and record genuine-data research, exact-candidate results and blockers in `docs_v2/V8_GATE_REPORT.md`. Store receipts under `baseline/v8-final/`. Run cumulative lanes from isolated manifests with existing no-TypeChain tooling.
- **Blockers.** Genuine compatible incident data and operational enrollment are open. Preserve the approved per-seed budgets and thresholds. Add no new detector without owner approval. Hosted and cumulative receipts can qualify only the exact implementation candidate.

- **Qualification checkpoint.** Fixture host scoring and compatibility passed 36 tests. Candidate `c493a265cb4a25ad8848719b5f7b565b84616b5f` compiled with TypeChain disabled. The initial seed 8101 took 72.700 seconds and failed the oracle-counting gate. The pinned Hypothesis runner includes initialization in its 40 configured steps while the count filter was requiring 40 post-initializer rules. Preserve its receipt, keep the 40 configured steps and count the 39 exercised rules after excluding initialization. Rerun seed 8101 on the corrected harness before starting the other fixed seeds.

- **Qualification checkpoint.** All 12 measured attempts completed on `c493a265cb4a25ad8848719b5f7b565b84616b5f` in 79.835 seconds of elapsed trial time. The corrected seed probe reported 163 executions against the 160-example configuration and underrepresented several fault classes. The qualification driver now caps credited sequences at 160 per seed, excludes repeated traces and uses an explicit seeded fault stratification while Hypothesis generates the traces, input classes, timing offsets and command preferences. Retain both initial receipts but exclude them from the final generated totals. The remaining actual-chain inventory adds an isolated restored-hold, RPC outage and deep-reorganization trial in `integration_v2/test_v8_final_faults.py`.

- **Running candidate.** Exact candidate `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f` has active fixed-seed and cumulative lanes. Nine seeds have exited successfully. Redacted history/tree scans each completed with zero unresolved findings. The V2 contract rerun passed all 11 tests after supplying the required Python Merkle vectors. The initial original cumulative lane passed both manifest checks, V1 and golden API, then timed out at its 300-second V2 cap during the last wallet integration module. Preserve it. Rerun the exact original V2 suite with the same cap after competing jobs finish, keeping its isolated workspace and original exit receipt.

## V8 final qualification recovery

- **Done.** Recovered the interrupted run on `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f`. All 16 seeds returned valid workload receipts for 2,560 sequences and 99,840 generated operations, with at least 75 activations per fault category. The measured twelve-attempt lane finalized four healthy cases and recorded zero submissions from its eight negative cases. Isolated V2 reruns passed the original and revised lanes at the existing 300-second cap. Both lanes retained valid V1, golden API and 107-path manifest receipts. [V8 gate report](V8_GATE_REPORT.md)
- **Next.** Stop at the V8 owner decision gate. Preserve the exact candidate and the separate qualification evidence. Submit the final exact candidate for hosted qualification after the local gate is resolved.
- **Blockers.** The property launcher receipts span 32,534.071 seconds against the 4,800-second elapsed limit and include recorded host suspension. Genuine incident distribution, operational enrollment and exact-candidate hosted results remain open. [Dataset proposal](V8_DATASET_DECISION.md)

## V8 owner decisions and Phase A completion

- **Done.** Verified the 16 seed receipts, 2,560 sequences, 99,840 generated operations, modeled safety timing, Windows suspension and exact-candidate evidence. Recorded **ELAPSED BUDGET EXCEEDED — OWNER-APPROVED SUSPENSION EXCEPTION** for this campaign. The original elapsed check remains failed. Completed the authorized Phase A sample with 21 verified connection streams, 17,815 rows and no matching SSH logs or adjudicable episodes. [Owner decision report](V8_OWNER_DECISION_REPORT.md)
- **Next.** Stop at the V8 owner decision gate. Preserve implementation `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f` and evidence commit `1fa59790`. The hosted inventory is ready for the future final candidate.
- **Blockers.** The preregistered dataset cannot supply independent SSH authentication evidence for this detector proposal. Genuine incident distribution, deployment-specific enrollment and exact-candidate hosted qualification remain open.

## V8 final dataset feasibility

- **Done.** Preserved candidate `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f`, qualification evidence `1fa59790`, owner decision `7c783a2`, and the suspension exception. Checked 195 CTU day listings and found 112 exact `conn`/`ssh` pairs in the April 28–30 Geo-3 and Geo-6 windows. Independent authentication records for those windows remain unverified. The June sample of 17,815 connection rows and zero SSH pairs remains a separate result. [Final feasibility report](V8_FINAL_DATASET_FEASIBILITY.md)
- **Next.** Stop at the owner decision gate for January 10, 2027. The report proposes either extending the schedule under the original genuine incident requirement or explicitly amending V8 to a controlled experimental milestone with a separate future operational gate.
- **Blockers.** No authorized, accessible cohort with independently adjudicated incidents and the frozen feature vector was established. Twente is a conditional operational SSH lead and the other paired telemetry supports bounded research. Genuine incident distribution, production enrollment and exact-candidate hosted qualification remain open.

## V8 controlled milestone scope amendment

- **Done.** Owner selected Option B for January 10, 2027. The milestone uses controlled experimental validation. Verified the local receipts and retained exact implementation `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f`, prior evidence, both 107-path manifests and the separately approved suspension exception. [Amended acceptance matrix](V8_GATE_REPORT.md)
- **Hosted and next.** All seven checks passed on PR #8 on the first hosted attempt. The four workflow records report the exact candidate SHA and the PR merge tree matches. **V8 MILESTONE READY — AWAITING EXPLICIT OWNER APPROVAL**. [PR #8](https://github.com/Hvishnuprasad-blockchain/ChainForensics/pull/8)
- **Deferred.** Genuine operational distribution is a separate qualification gate. Deployment-specific enrollment and production activation remain outside the controlled milestone. [Future operational validation](V8_GENUINE_OPERATIONAL_VALIDATION.md)

## V8 final owner approval

- **Done.** The owner explicitly approved the amended January 10, 2027 controlled experimental milestone for `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f`, with qualification record `287b8290f5e13f5d26e62884b76f8ab47a12da59`. Reverified all seven successful checks on open PR #8, both hosted cumulative lanes, both 107-path manifests, the empty protected-path diff from V7, the default-off flags and the amended acceptance matrix. The approval commit is identified by `v2-V8-approved`. [V8 gate report](V8_GATE_REPORT.md) · [PR #8](https://github.com/Hvishnuprasad-blockchain/ChainForensics/pull/8)
- **Deferred.** Genuine incident distribution remains **DEFERRED — GENUINE OPERATIONAL VALIDATION NOT COMPLETED**. The elapsed-budget failure and owner-approved suspension exception are preserved. Recovery and host-tamper activation remain disabled pending deployment-specific enrollment. [Future operational gate](V8_GENUINE_OPERATIONAL_VALIDATION.md)
- **Next.** Stop at V8 approval. PR #8 remains open at the qualified candidate. V9 awaits its original master prompt and explicit owner authorization.

## V9 Slice 1 planning checkpoint

- **Done.** Verified the V2, V6 and V8 approval references, V8 candidate/evidence ancestry and the exact annotated V8 tag. Reconstructed both protected baselines and independently read back 107 of 107 files in each. Protected paths, manifests and editor fixtures matched V7 approval. Existing V2 contracts matched V8 approval. Wrote the [architecture, rule table and qualification budgets](V9_ARCHITECTURE_PROPOSAL.md) and [failure ADR](ADR-V2-006-TX-FIREWALL-FAILURE.md).
- **Next.** Stop at explicit owner review of the proxy design, rule table, failure handling and numerical acceptance criteria. Slice 2 requires approval.
- **Blockers.** Owner approval is pending. This slice was documentation only and produced no runtime qualification results. V8 genuine operational validation remains deferred.

## V9 Slice 2 completion

- **Done.** Implemented the opt-in local monitor proxy and versioned transaction/ABI decoder at `b3a1b6a624a6431c7c72b04191b68499641837a8`. Recorded the owner-required clarifications. Final WSL focused run passed 126 tests in 11.40 s at 87.88% statement coverage. Both protected lanes independently verified all 107 files before and after. [Slice 2 report](V9_SLICE_2_REPORT.md)
- **Next.** Stop for owner review. Slice 3 requires explicit authorization.
- **Blockers.** Enforce awaits rules, authorization and durable evidence dependencies. Final qualification budgets remain unmeasured. V8 genuine operational validation remains deferred.

## V9 Slice 3 completion

- **Done.** Owner accepted Slice 2 and authorized Slice 3 only. Added the rule table, rolling source limits, bounded simulation and atomic local monitor journal in `037c9a16511bf18ffd7e4bfec69f3d98e29a6931`. The final WSL2 focused run passed 68 tests in 9.64 s at 93.19% core statement coverage. Both original and corrected manifests independently verified 107 of 107 protected files before and after testing. [Slice 3 report](V9_SLICE_3_REPORT.md)
- **Next.** Stop for owner review. Slice 4 requires explicit authorization. Verify the V3 critical-anchoring clarification before Slice 5.
- **Blockers.** Operational enforce remains unavailable. Final qualification budgets and external journal contention remain to be measured. V8 genuine operational validation remains deferred.

## V9 Slice 4 completion

- **Done.** Owner accepted Slice 3 and authorized Slice 4 only. Added enrolled policy recommendations, signed single-use approval, protected API and dashboard confirmation, and fixture-qualified Telegram delivery in `9199042d2a7a205ab854746960f79124ca2dc77f`. Final WSL2 run passed 85 tests in 17.32 s at 90.36% core statement coverage. Both manifests independently verified all 107 protected files before and after testing. [Slice 4 report](V9_SLICE_4_REPORT.md)
- **Next.** Stop for owner review. Verify the V3 critical-anchoring clarification before Slice 5.
- **Blockers.** Operational enforce and execution remain disabled. Sixteen parallel redemptions produced one successful consumption and one journal admission gap. Final concurrency and latency budgets remain unmeasured. V8 genuine operational validation remains deferred.

## V9 Slice 4 targeted remediation

- **Done.** Reproduced stale revision consumption on the owner-rejected revision, then fenced the current V8 revision through approval commit in `809318c5c35ffb15f09d329389685b6cea080689`. The original suite plus deterministic regressions passed 88 tests in 19.70 s at 90.23% core statement coverage. Both protected baselines verified 107/107 before and after. The V3 anchoring clarification passed read-only architecture review. [Remediation report](V9_SLICE_4_REPORT.md)
- **Next.** Stop for explicit owner review. Slice 5 worker and on-chain qualification require separate authorization.
- **Blockers.** Operational enforce, guardian and transaction execution remain disabled. Final concurrency and latency budgets remain unmeasured. V8 genuine operational validation remains deferred.

## V9 Slice 4 owner approval and Slice 5 architecture checkpoint

- **Done.** Recorded explicit Slice 4 approval at implementation `809318c5c35ffb15f09d329389685b6cea080689` and qualification `8794333ddd12afdb6460d5b1eedb71b7a91dce3a`. Verified the accepted receipts, retry and freshness evidence, and both 107-file baselines against the protected V8 approval. Preserved the original and remediation failures. [Slice 4 approval](V9_SLICE_4_REPORT.md)
- **Next.** Stop for owner review of the [Slice 5 architecture proposal](V9_SLICE_5_ARCHITECTURE_PROPOSAL.md). Implementation and later final qualification each require explicit authorization.
- **Blockers.** Worker and on-chain qualification and final performance measurements remain pending. Operational enforcement, guardian and transaction execution remain disabled. V8 genuine operational validation remains deferred.

## V9 Slice 5 controlled qualification checkpoint

- **Done.** Implemented the additive PolicyLedger, worker, and guardian and wallet authority review at `ca986a9e1bce2e40e4479918afe0c8eb6fb0a1cd`. Attempted focused qualification and retained the failures. The 21 contract tests passed. The Python result was 311 passed and one performance failure at 90.39% core coverage. Both protected baselines verified 107/107. [Slice 5 report](V9_SLICE_5_REPORT.md)
- **Next.** Stop at the performance blocker. Await the owner's decision before further remediation or final qualification.
- **Blockers.** Additional proxy latency while anchoring exceeded the p95 and p99 limits. Operational enforcement, guardian execution and wallet transaction execution remain disabled. V8 genuine operational validation remains deferred.

## V9 Slice 5 performance remediation checkpoint

- **Done.** Resumed the existing profile and batching changes. Recorded candidate `165b3581bfa18d1928cfd74edf6f051a9433a370` and qualification evidence `4923e40b759fcf53ef5544a021b2899946529afc`. Both protected baselines verified 107/107. [Slice 5 report](V9_SLICE_5_REPORT.md)
- **Next.** Stop at the p95 gate for owner review.
- **Blockers.** The full run measured 20.110 ms p95 and one of five independent repeats measured 15.138 ms against the 15 ms limit. The p99 and finality bounds passed on the final implementation. V8 genuine operational validation remains deferred.

## V9 Slice 5 second performance remediation checkpoint

- **Done.** Profiled isolated and full runs and removed duplicate signing for exact prepared inputs at `7161e50972baba8782f5753d200cbecba07d4cdd`. Qualification `a3f636da4cb9fd7d0184d323d95e9c4147d238f3` records 318 passing Python tests, 21 passing contract tests, 89.64% core coverage and both 107-file manifest checks. [Slice 5 report](V9_SLICE_5_REPORT.md)
- **Next.** Stop at the p95 gate for owner review.
- **Blockers.** Three of five independent repeats passed. Two measured 16.538 ms and 15.929 ms p95 against 15 ms. The full Python run, p99 and finality passed. V8 genuine operational validation remains deferred.

## V9 Slice 5 third stability checkpoint

- **Done.** Profiled passing and failing trials on runtime `7161e50`. The unchanged candidate passed all five new official repeats, 318 Python tests and 21 contract tests at 89.64% core coverage. Both protected baselines verified 107/107. Qualification receipts are at `e133db4`. [Slice 5 report](V9_SLICE_5_REPORT.md)
- **Next.** Owner review of the proposed qualification environment comparison.
- **Blockers.** Earlier official misses on the same runtime and new diagnostic excursions leave p95 stability unresolved. Operational execution remains disabled. V8 genuine operational validation remains deferred.

## V9 controlled experimental milestone amendment

- The owner conditionally accepted the frozen Slice 5 focused evidence at `7161e50`, `253fa1d`, `a5dd021` and `3d8ffc3`. The focused additional proxy p95 gate remains failed at the original 15 ms threshold under the accepted experimental-only exception.
- The original enforce and operational execution requirements are deferred. The retained final experimental gates remain open. [Amendment and evidence map](V9_GATE_REPORT.md)

## V9 controlled experimental qualification stopped

- The registered campaign at `afaf633` used frozen runtime `7161e50`. Focused, decoder, generated stateful, local-chain, race and contract lanes passed. Both cumulative V2 suites failed the SQL-safety guard and the 85% coverage floor, reporting 64.94%. The campaign stopped before final security, matched-load and hosted checks.
- Both protected manifests independently verified 107/107 before and after, with an empty protected diff against V8 approval. The accepted historical focused p95 exception remains a failed measurement with owner disposition. [Gate report](V9_GATE_REPORT.md)

## V9 targeted SQL and cumulative scope remediation

- Runtime refrozen at 2ef9f94 after the unchanged SQL guard and journal readiness passed. Cumulative and V9 coverage retain separate 85% gates. The failed predecessor campaign remains documented. [Gate report](V9_GATE_REPORT.md)

## V9 successor matched-latency gate

Candidate `397ea93` passed both cumulative baselines and completed the registered concurrency-1 lane. Monitor p95/p99 were 83.259/173.012 ms and anchoring p95/p99 were 39.871/82.226 ms. The successor stopped at the latency gate. Both protected manifests verified 107/107 after execution. Concurrency 8 and hosted qualification remain open. [Gate report](V9_GATE_REPORT.md)

## V9 experimental closure owner decision

The owner accepted the listed historical focused and matched performance exceptions for the January 10 experimental milestone. Concurrency 8 and original operational qualification remain deferred. Candidate `397ea93` had six of seven exact-candidate hosted checks pass. The hosted npm audit failed with 10 high-severity findings, so closure remains blocked. Monitor median and maximum remain outside the listed exceptions. Both protected manifests verified 107/107. [Gate report](V9_GATE_REPORT.md)

## V9 one-shot dependency successor

Candidate `71b8e77` resolved the hosted npm audit with zero findings under the original gate and verified both protected manifests 107/107. Six hosted checks passed. V2 integrity failed two V7 SQLite lock cases and remains mandatory. All seven measured performance exceptions and the deferred scope are recorded. [Gate report](V9_GATE_REPORT.md)

## V7 contention remediation boundary

- Hosted lock failure is in the approved heartbeat read path. Bounded reproduction did not trigger the CI failure. A runtime read-path change requires separate owner authorization. [Gate report](V9_GATE_REPORT.md)

## V9 amended experimental candidate ready for final owner approval

The authorized V7 heartbeat snapshot amendment passed the deterministic and affected regression checks. Candidate `a1ab472` passed all seven exact-candidate hosted checks and the zero-finding npm audit. Both protected manifests verified 107/107, with the authorized heartbeat delta pinned separately. Original V9 performance failures, the seven experimental exceptions and deferred requirements remain documented. [Gate report](V9_GATE_REPORT.md)

## V9 controlled experimental milestone owner approval

The owner approved candidate 1ab472 and qualification evidence 3fb2045. All seven exact-candidate hosted checks passed. Seven performance exceptions and deferred requirements remain recorded. [V9 gate report](V9_GATE_REPORT.md)

## V2 original completion branch

The separate completion branch implements local enforce screening and the scoped guardian pause and wallet revocation entry points. Focused disposable-chain evidence covers authorized writes, policy denials, unavailable journals, authorization changes, replay rejection and eight overlapping clients. The original latency, complete successor recovery and qualification gates remain open. [Completion checkpoint](V2_ORIGINAL_COMPLETION.md)

Implementation `fd38624` passed 442 focused checks at 88.53% V9 coverage. The explicit recovery scheduler and 12-attempt chain run passed. The focused anchoring probe met its p95 limit. The matched diagnostic exceeded six original latency limits, so the final concurrency-8, cumulative and hosted lanes remain pending. [Successor gate](V2_ORIGINAL_COMPLETION.md#successor-gate)

- Done. NFT actions, scoped timed blocking and ambiguous dispatch reconciliation passed the affected run of 126 tests. The recovered enforce journal finalized on PolicyLedger.
- Next. Revisit the six unmatched limits when an attributable correction is available, then run the original qualification gates.
- Blockers. Existing timing evidence supports no runtime correction. Genuine V8 validation remains deferred pending the incident cohort and independent ground truth. [Functional checkpoint](V2_ORIGINAL_COMPLETION.md#successor-gate)

- Done. `ab55ea3` passed all seven exact-candidate hosted checks and 450 local focused tests at 88.39% coverage. Both cumulative lanes and protected inputs were verified for reuse.
- Next. Attribute the missing durable journal decision and remaining latency shortfall before another matched campaign.
- Blockers. Concurrency-1 stopped in repetition two with 223 of 224 decisions. Concurrency-8 remains gated. Twelve of 17 working groups are closed. [Final gate report](V2_ORIGINAL_COMPLETION.md#final-gate-report-for-ab55ea3)

- Done. Correlated the missing observation with raw submission 91. The single instrumented arm durably finalized all 224 decisions. Added and tested an explicit decision check at queue drain.
- Next. Use the new accounting receipt to distinguish observation and journal failure if the gap recurs.
- Blockers. The original loss remains unattributed. Final matched qualification stays open at 12 of 17 working groups closed. [Gate report](V2_ORIGINAL_COMPLETION.md#final-gate-report-for-ab55ea3)

- Done. The registered `6215550` attempt completed all five repetitions with 3,360 of 3,360 durable decisions, zero gaps and 1,120 finalized anchoring decisions.
- Next. Resume matched qualification only when measured attribution supports a correction to the remaining latency failures.
- Blockers. Three monitor and two anchoring limits failed. The original enforce-specific and concurrency-8 gates remain open. [Registered attempt](V2_ORIGINAL_COMPLETION.md#registered-concurrency-1-attempt-on-6215550)

- Done. Added the enforce matched arm and verified its managed and raw submissions, independent denial, durable decisions and dispatch evidence.
- Next. Isolate a specific enforce screening or anchoring delay before attempting a runtime correction.
- Blockers. Three enforce and two anchoring limits missed in the diagnostic. Final qualification stays at 12 of 17 groups closed. [Enforce readiness](V2_ORIGINAL_COMPLETION.md#enforce-matched-readiness)

- Done. `0e4769c` reads enforce anchor admission predicates in one SQLite snapshot. All 52 affected checks passed.
- Next. Resume only when evidence supports a further correction to the residual tails.
- Blockers. One corrected readiness repetition still missed enforce p95 and p99, anchoring p95 and p99, and monitor median. [Corrected readiness](V2_ORIGINAL_COMPLETION.md#targeted-enforce-admission-correction)

- Done. The owner approved Sprint V9 as a controlled functional release at exact hosted candidate `ab55ea3`. The release tag is `v2-V9-controlled-functional-approved`.
- Next. Track the original performance and scalability gates as future stabilization work.
- Blockers for original qualification. Matched latency, full concurrency-1, concurrency-8 and genuine V8 operational validation remain open. The original count remains 12 of 17 groups. [Controlled functional approval](V9_CONTROLLED_FUNCTIONAL_APPROVAL.md)
