# ChainForensics repository map

## Frozen v1

`v1-frozen` points to `2e98ef9269c0ff17b063709c7c46073649060eb7`. The Slice 1 integrity manifest covers its 105 tracked files and two local VS Code files.

| Paths | Contents |
| --- | --- |
| `chainforensics/`, `contracts/`, `dashboard/` | Python application, Solidity ledger, and dashboard |
| `evaluation/`, `data/`, `docs/`, `ARCHITECTURE.md`, `SECURITY.md`, `ChainForensics_Comprehensive_Research_Report.docx` | Evaluation, tracked data, and v1 reference material |
| `tests/`, `test/ForensicLedger.test.js`, `conftest.py`, `pytest.ini`, `hardhat-tests/` | Python and Hardhat tests and configuration. `hardhat-tests/` was empty at freeze. |
| `.github/`, `.vscode/launch.json`, `.vscode/tasks.json` | v1 CI and local editor configuration |
| `.gitignore`, `Dockerfile`, `hardhat.config.js`, `package.json`, `package-lock.json`, `requirements.txt` | Build and dependency configuration |
| `scripts/`, `types/`, `run_live_system.py`, `load_test_detect.py`, `load_test_report.json`, `coverage.json`, `logs/training_runs.jsonl` | Scripts, contract types, and tracked outputs |

## Sprint V0 additions

| Path | Purpose |
| --- | --- |
| `REPO_MAP.md` | Inventory of frozen v1 paths and additive files |
| `baseline/README.md` | Baseline commands, outcomes, and manifest scope |
| `baseline/manifest.sha256` | SHA-256 file-integrity checksums |
| `baseline/pytest.log` | Python suite and coverage startup output |
| `baseline/hardhat.log` | Hardhat suite startup output |
| `baseline/hardhat-linux.log` | Full contract baseline output and exit code from Ubuntu WSL 2 |
| `baseline/pytest-linux.log` | Full Python baseline output, warnings, and exit code from Ubuntu WSL 2 |
| `baseline/python-coverage.json` | Machine-readable Python statement coverage from the Linux run |
| `baseline/linux-pip-freeze.txt` | Resolved Python dependency versions for the Linux run |
| `baseline/linux-pip-install.json` | Python package download provenance and digests for the Linux run |
| `baseline/v1-api-golden.json` | Ten captured v1 API success and error cases with v2 features off |
| `baseline/v0-slice2.log` | Slice 2 tests, mutation demonstrations, coverage, and exit code |
| `coverage_matrix.json` | Generated attack-surface coverage matrix |
| `docs_v2/PROGRESS.md` | Sprint status and Slice 1 handoff |
| `cf_v2/__init__.py` | Additive v2 Python package |
| `cf_v2/__main__.py` | Flag-validating local API entry point |
| `cf_v2/flags.py` | Typed feature flags and strict environment parsing |
| `contracts_v2/.gitkeep` | Reserved directory for additive contracts |
| `scripts_v2/launch.ps1` | Windows v2 launcher |
| `scripts_v2/launch.sh` | Linux v2 launcher |
| `tests_v2/__init__.py` | V2 regression test package |
| `tests_v2/golden.py` | Frozen v1 API capture and snapshot comparison |
| `tests_v2/import_boundary.py` | Frozen source import guard |
| `tests_v2/integrity.py` | Protected file SHA-256 verifier |
| `tests_v2/test_flags.py` | Flag defaults, supported values, rejection, and launch tests |
| `tests_v2/test_hashing_rule.py` | AST enforcement of the V2 HashProvider boundary |
| `tests_v2/test_regression.py` | Golden, import, integrity, and mutation checks |
| `docs_v2/HASHING_RULE.md` | Hashing rule and activation notes |
| `docs_v2/V0_SLICE2_CHECKS.md` | Manual Slice 2 verification on the existing WSL runner |
| `.github/workflows/v0.yml` | Additive Linux regression and security workflow |
| `baseline/ci-editor/launch.json` | Verified local editor launch fixture for isolated CI replay |
| `baseline/ci-editor/tasks.json` | Verified local editor task fixture for isolated CI replay |
| `baseline/gitleaks-frozen-review.json` | Exact frozen digest, rules, and spans for nine reviewed findings |
| `baseline/v0-gate/` | Gate-start table and suite receipts, initial security results, and dependency audit |
| `baseline/v0-gate/diagnostics/` | Location-only history and tree reports for the nine original matches |
| `baseline/v0-gate/recheck/` | Gate-end table and suite receipts, reviewed security reports, and final exit codes |
| `demo_profile.env` | Inactive V14 demo flag profile |
| `docs_v2/V0_PREFLIGHT.md` | Sandbox results and manual network, admin, and gate commands |
| `docs_v2/V0_SECRET_REVIEW.md` | Finding-by-finding classification and review scope |
| `docs_v2/V2_PLAN.md` | Sprint order, flag values, and rollback |
| `scripts_v2/gate_wsl.sh` | Manual gate using the verified WSL environment |
| `scripts_v2/install_gitleaks.sh` | Checksum-verified installation of the pinned secret scanner |
| `scripts_v2/local_ledger.cjs` | Loopback deployment using an ephemeral test account |
| `scripts_v2/prepare_ci.cjs` | Checksum-verified reconstruction of frozen bytes in isolated CI |
| `scripts_v2/review_secret_findings.cjs` | Verify exact finding identity and emit dispositions without values |
| `scripts_v2/run_all.py` | Cumulative V0 regression runner and summary table |
| `scripts_v2/scan_secrets.sh` | Redacted secret scans with location-only finding reports |
| `scripts_v2/stage_linux_npm.cjs` | Linux install metadata derived from the frozen npm lock |

## Sprint V1 additions

| Path | Purpose |
| --- | --- |
| `docs_v2/ATTACK_SURFACE.md` | Confirmed deployment inventory, planned interfaces, and STRIDE analysis |
| `scripts_v2/generate_coverage_matrix.py` | Inventory validation and deterministic coverage matrix generation |
| `tests_v2/test_coverage_matrix.py` | Matrix consistency and incomplete-row rejection |
| `cf_v2/security_event.py` | Strict immutable SecurityEvent and allowlisted details |
| `cf_v2/v1_event_adapter.py` | Read-only mapping from frozen v1 forensic events |
| `tests_v2/test_security_event.py` | Event validation, serialization, and adapter tests |
| `dependencies_v2/requirements-linux.lock` | Hash-pinned Linux Python runtime dependencies for v2 |
| `dependencies_v2/npm/package.json` | Exact direct Node toolchain dependencies for v2 |
| `dependencies_v2/npm/package-lock.json` | Resolved Node toolchain for WSL2 and CI audits |
| `.github/workflows/v1.yml` | Coverage matrix check and Python and npm audits |
| `docs_v2/V1_EVENTS_AND_DEPENDENCIES.md` | Schema mapping, lock provenance, and audit exception policy |
| `scripts_v2/check_npm_transport.cjs` | Loopback regression for the locked Undici, ws, and ethers packages |
| `scripts_v2/recheck_npm_wsl.sh` | Isolated npm audit recheck and targeted WSL2 regression receipts |
| `scripts_v2/zod_compat/apply.cjs` | Fail-closed replay of the reviewed Hardhat Zod compatibility patch |
| `scripts_v2/zod_compat/provenance.json` | Registry origin, lock digest, and exact pre- and post-patch digests |
| `scripts_v2/zod_compat/check-zod-runtime.mjs` | Locked Zod version and Hardhat invalid-input compatibility |
| `scripts_v2/zod_compat/check-zod-extended.mjs` | Network, Mocha, and forbidden-field validation cases |
| `baseline/v1-revised.sha256` | Separate 107-file checksum manifest for the authorized corrections |
| `docs_v2/V1_BASELINE_REVISION.md` | Scope, justification, and original and revised checksums |
| `scripts_v2/install_audited_node.sh` | Shared audited Linux Node installation and verified patch replay |
| `tests_v1_revision/test_corrections.py` | Corrected-baseline RPC fallback and database startup checks |
| `baseline/v1-hosted-ci.json` | PR #1 head SHA and the six successful hosted check receipts |

## Sprint V2 additions

| Path | Purpose |
| --- | --- |
| `cf_v2/canonical.py` | Versioned canonical UTF-8 JSON encoder and strict parser |
| `cf_v2/hash_provider.py` | Hash policy, typed digests, payload framing and dual hashing |
| `cf_v2/hash_chain.py` | SQLite persistence and externally checkpointed chain verification |
| `cf_v2/merkle.py` | Ordered Merkle trees, typed proofs and inclusion verification |
| `cf_v2/legacy_sha256.py` | Read-only verification through the imported V1 event hash |
| `cf_v2/verification.py` | Public Python evidence verifier with structured outcomes |
| `docs_v2/ADR-V2-001-CANONICALIZATION.md` | Canonical evidence serialization decision |
| `docs_v2/ADR-V2-002-LEDGER-DIGEST-LAYOUT.md` | Proposed Solidity digest ABI, head transitions and role policy |
| `docs_v2/ADR-V2-003-ON-CHAIN-VERIFICATION.md` | Proposed native proof rules and off-chain trust boundary |
| `docs_v2/v2-cryptographic-vectors.json` | Canonical payload and known-answer vectors |
| `tests_v2/test_v2_integrity.py` | Vector, canonicalization, legacy, Merkle and SQLite tests |
| `tests_v2/test_v2_integrity_properties.py` | Deterministic Hypothesis corpus and tamper-detection properties |
| `dependencies_v2/requirements-test-linux.lock` | Hash-pinned property-test tools for Ubuntu and CI |
| `scripts_v2/qualify_v2_slice1.sh` | Ubuntu environment and baseline verification, test and audit receipts |
| `.github/workflows/v2.yml` | Focused integrity tests, test-lock audit and receipt uploads |
| `baseline/v2-slice1.vghjMm/` | Offline Slice 1 baseline, pytest and coverage receipts |
| `baseline/v2-slice1.dUQykn/` | Owner-run dependency install, audit and initial property-test receipts |
| `baseline/v2-slice1.s37qIo/` | Corrected Hypothesis replay and generated case counts |
| `contracts_v2/ForensicLedgerV2.sol` | Approved additive forensic anchoring and native Merkle verification contract |
| `hardhat.v2.config.js` | Separate qualified Hardhat compile, artifact and test paths for the V2 contract |
| `test_v2/ForensicLedgerV2.test.js` | Contract transitions, revert coverage, proof parity and gas tests |
| `scripts_v2/merkle_vectors.py` | Generates native parity vectors directly from the Python Merkle implementation |
| `scripts_v2/qualify_v2_contract.sh` | Isolated V2 Solidity compilation and Hardhat receipts |
| `baseline/v2-slice3.PzRt61/` | Qualified compile, toolchain, Hardhat and gas receipts |
| `cf_v2/anchor_queue.py` | Durable SQLite FIFO, nonce sequencing and signed transaction replay |
| `cf_v2/ledger_client.py` | Web3 transport and confirmation-pinned ledger snapshots |
| `cf_v2/migration.py` | Additive V2 SQLite migration and rollback |
| `cf_v2/reconcile.py` | Read-only ledger and database reconciliation |
| `cf_v2/verification_request.py` | Shared strict API and CLI verification request schema |
| `cf_v2/verify_api.py` | Flag-gated public verification route |
| `cf_v2/cli.py` | Public verification and reconciliation CLI and explicit migration commands |
| `tests_v2/test_v2_integration.py` | Queue, public verification, reconciliation and migration tests |
| `integration_v2/test_local_ledger.py` | Live loopback signing, receipt, confirmation and verification integration |
| `docs_v2/V2_INTEGRITY_OPERATIONS.md` | Verification, migration, queue and ledger trust configuration |
| `scripts_v2/qualify_v2_gate.sh` | Isolated final cumulative regression against both baseline lanes |
| `scripts_v2/verify_v2_hosted_gate.sh` | Owner-run audits, exact-commit submission and hosted check verification |
| `baseline/v2-slice4.uLJQND/` | Slice 4 integration and coverage receipts |
| `docs_v2/V2_GATE_REPORT.md` | Sprint V2 verdict and exact qualification receipts |
| `cf_v2/logging_strategy.py` | Logging flush policies, durable evidence ingestion and ledger queue recovery |
| `tests_v2/test_logging_strategy.py` | Evidence equivalence, flush boundaries, idempotency and crash recovery tests |
| `docs_v2/V3_LOGGING_OPERATIONS.md` | Logging configuration, ledger mapping, WAL durability and recovery model |
| `baseline/v3-slice1/qualification.md` | WSL2 strategy unit, coverage and live integration qualification receipt |
| `scripts_v2/v3_experiment.py` | Seeded logging runs, receipt metrics and disposable replica checks |
| `tests_v2/test_v3_experiment.py` | Workload determinism, integrity detection and metric denominator checks |
| `docs_v2/V3_RESEARCH_METHOD.md` | Workload, timing, cost and synthetic integrity-fault assumptions |
| `scripts_v2/v3_sweep.py` | Resumable seeded sweep with one atomic receipt per run |
| `scripts_v2/v3_report.py` | Regeneration of statistics, tables and figures from V3 receipts |
| `scripts_v2/v3_smoke.sh` | Bounded simulation and actual local-ledger smoke qualification |
| `tests_v2/test_v3_report.py` | Known-answer statistics, Pareto, resume and reproducibility checks |
| `scripts_v2/v3_hash_study.py` | Repeated hash timing, local anchor receipts, storage observations and mitigations |
| `tests_v2/test_v3_hash_study.py` | Hash timing output, runtime capability and provenance checks |
| `baseline/v3-smoke/` | Bounded plan, per-run receipts, summary, generated CSV tables and figures |
| `baseline/v3-hash/` | Hash and actual-gas benchmark, runtime metadata, storage observations and regenerated tables |
| `docs_v2/ADR-V2-004-LOGGING-AND-SHA512.md` | SHA-512 policy, measured trade-offs and provisional record-class recommendations |
| `scripts_v2/qualify_v3_local.sh` | Candidate-bound local cumulative, protected-path and offline secret-scan receipts |
| `baseline/v3-gate/` | Initial cumulative and secret-scan evidence on the first candidate |
| `baseline/v3-gate-recheck/` | Passing cumulative and secret-scan evidence on the corrected candidate |
| `docs_v2/V3_GATE_REPORT.md` | Sprint V3 local qualification, research results and outstanding final gate items |
| `scripts_v2/v3_finalize.py` | Full-sweep receipt validation, final report generation and ADR tables |
| `docs_v2/V3_FINAL_QUALIFICATION.md` | Research, dependency audit and exact-commit hosted qualification procedure |
| `baseline/v3-full-run/` | Owner sweep plan, 660 receipts, final tables and research figures |
| `baseline/v3-submission-scan/` | Exact-submission redacted scans, reproducibility and protected-path verification |
| `baseline/v3-remote/55c19f1e30b63b952f4bd234d83cb280faa0bb2f/` | Dependency audit and PR #3 hosted qualification receipts bound to the exact commit |
| `baseline/v2-gate.3iWbzO/` | Final cumulative regression, baseline and redacted scan receipts |
| `baseline/v2-hosted.Da66FL/` | Commit-bound Python and npm audits, remote tag check and submission receipt |
| `baseline/v2-hosted-recheck.qLv1AX/` | Completed commit-bound hosted rollup for PR #2 |

## Sprint V4 additions

| Path | Purpose |
| --- | --- |
| `docs_v2/V4_GATEWAY_DESIGN.md` | Proposed rule table, authentication, route inventory and qualification design |
| `docs_v2/ADR-V2-005-GATEWAY-FAILURE.md` | Proposed V2 launcher isolation, liveness and recovery policy |
| `cf_v2/gateway/__init__.py` | Gateway package boundary |
| `cf_v2/gateway/app.py` | ASGI request policy, HTTP proxy and authenticated SSE/WebSocket relays |
| `cf_v2/gateway/auth.py` | HS512 credentials, rotation and trusted operator issuance |
| `cf_v2/gateway/policy.py` | Authoritative route table, strict schemas and bounded heuristic checks |
| `cf_v2/gateway/evidence.py` | Bounded, redacted handoff to the V3 logging and anchoring pipeline |
| `cf_v2/gateway/launch.py` | TLS-facing gateway and loopback-only upstream supervisor |
| `cf_v2/gateway/dashboard.py` | Same-origin browser sign-in and dashboard pages |
| `cf_v2/gateway/dashboard.js` | Local browser client for dashboard reads and actions |
| `tests_v2/test_gateway.py` | Isolated gateway, stream, browser and launcher qualification |
| `cf_v2/monitoring.py` | V5 bounded replay, authorized lab metadata capture and RPC rules |
| `cf_v2/alerts.py` | V5 alert aggregation, evidence references and delivery state |
| `cf_v2/notification_channels.py` | V5 Telegram, TLS SMTP and desktop providers |
| `cf_v2/live_service.py` | V5 gateway lifecycle, evidence submission and alert SSE |
| `tests_v2/test_v5_monitor.py` | V5 deterministic monitoring and notification fixtures |
| `scripts_v2/qualify_v5_local.sh` | V5 WSL qualification with disposable databases |
| `scripts_v2/v5_latency.py` | V5 fake and owner-operated Telegram acknowledgment measurements |
| `scripts_v2/v5_dataset.py` | Compatibility smoke for the existing detector and CICIDS2017 records |
| `docs_v2/V5_MONITORING.md` | V5 operation, coverage and limitations |
| `docs_v2/V5_GATE_REPORT.md` | V5 exact-submission qualification, verdict and receipt links |
| `tests_v2/test_gateway_sql.py` | Syntax-aware V2 SQL construction checks and fixtures |
| `scripts_v2/v4_equivalence.py` | Monitor-mode golden comparison and matched loopback latency |
| `scripts_v2/qualify_v4_gate.sh` | Local, audit, submit and hosted exact-commit qualification phases |
| `docs_v2/V4_GATEWAY_OPERATIONS.md` | Protected launch, credentials, telemetry and deployment limits |
| `docs_v2/V4_GATE_REPORT.md` | Final V4 verdict and exact qualification receipt index |
| `baseline/v4-qualification/3ca8d75cee7cab5ebed27af0bce182dbf8f7a64a/` | Final focused, cumulative, audit and hosted receipts |

## Sprint V6 additions

| Path | Purpose |
| --- | --- |
| `cf_v2/wallet_watcher.py` | Chain policy validation, RPC ingestion, reorg recovery and durable evidence outbox |
| `cf_v2/wallet_detectors.py` | Confirmed ledger, operator, watched-address and lookalike rules |
| `tests_v2/test_wallet_watcher.py` | Deterministic watcher recovery and wallet observation fixtures |
| `integration_v2/test_wallet_local.py` | Disposable Hardhat wallet, evidence and gateway tests |
| `scripts_v2/qualify_v6.sh` | Exact-commit local qualification and hosted PR workflow |
| `docs_v2/V6_WALLET_OPERATIONS.md` | Watch configuration, operations and supported observation limits |
| `docs_v2/V6_GATE_REPORT.md` | V6 gate status and qualification receipts |
| `baseline/v6-qualification/14af7bcd0a32f330424f17b16c66b7df2fc5c73d/` | Exact candidate receipts and verified unchanged-input receipt reuse |

## Sprint V7 planning additions

| Path | Purpose |
| --- | --- |
| `docs_v2/V7_CORRELATION_DESIGN.md` | Proposed event normalization, explicit entity linking, campaign rule and durable alert threading |
| `docs_v2/V7_HEALTH_DESIGN.md` | Proposed component inventory, isolated sentinel, durable alert evidence and authenticated coverage API |
| `docs_v2/V7_MEASUREMENT_PLAN.md` | Proposed independent labels, workloads, timing endpoints and acceptance thresholds |
| `cf_v2/correlation.py` | V7 journal projection, scoped links, campaign state and revision outbox |
| `tests_v2/test_v7_correlation.py` | Disposable V7 campaign, relationship and replay qualification |
| `cf_v2/health/__init__.py` | V7 health runtime package |
| `cf_v2/health/components.py` | Deployment inventory, heartbeat store and worker progress reporting |
| `cf_v2/health/sentinel.py` | Independent sentinel, emergency outbox and V2 evidence importer |
| `tests_v2/test_v7_health.py` | Sentinel policy, independent delivery, and evidence recovery fixtures |
| `cf_v2/health/coverage.py` | Validated static inventory and live health view through V4 |
| `tests_v2/test_v7_coverage.py` | Coverage freshness and authenticated route qualification |
| `integration_v2/test_v7_local.py` | Isolated worker failures and trusted-head verification on Hardhat |
| `scripts_v2/v7_measure.py` | Preregistered campaign corpus, V5 comparison and measurement receipts |
| `scripts_v2/v7_health_summary.py` | Independent sink timing, per-run aggregates and missing-trial validation |
| `scripts_v2/qualify_v7.sh` | Exact-commit V7 qualification and hosted workflow |
| `docs_v2/V7_OPERATIONS.md` | V7 runtime settings, evidence operation and monitoring boundaries |
| `docs_v2/V7_GATE_REPORT.md` | V7 qualification verdict, measurements, original failures and exact hosted checks |
| `baseline/v7-qualification/approved-campaign-manifest/manifest.json` | Frozen campaign labels, run seeds and approved thresholds |
| `baseline/v7-qualification/f38c5159131520971188ec28c7e162e3c4c4f0ee/` | V7 candidate campaign, health, cumulative, security and hosted receipts |

## Sprint V8 planning

| Path | Purpose |
| --- | --- |
| `docs_v2/V8_ARCHITECTURE_PROPOSAL.md` | Conditional Slice 1 approval and architecture for scoring, recovery, confirmation and qualification |
| `cf_v2/threat_score.py` | Approved V8 formula, normalization, class severity table and score explanation |
| `cf_v2/threat_projection.py` | Durable scoring projection, recurrence, campaign provenance and V2 incident view |
| `tests_v2/test_v8_threat_score.py` | Formula, taxonomy, input and threshold regression checks |
| `tests_v2/test_v8_threat_projection.py` | Journal, campaign, restart and gateway qualification |
| `docs_v2/V8_SLICE_1_REPORT.md` | Scoring validation, incident provenance, focused qualification and Slice 2 decision gate |

## Sprint V8 Slice 2

| Path | Purpose |
| --- | --- |
| `cf_v2/recovery_evidence.py` | Strict enrolled admission, sensor, mitigation, health and recurrence evidence and live predicates |
| `cf_v2/recovery_verifier.py` | Durable attempts, bounded claims, fenced check persistence, recurrence and gated confirmation candidates |
| `cf_v2/host_integrity.py` | Host/asset-scoped fixture schema, independent attestation validation and scoring |
| `contracts_v2/RecoveryRegistryV2.sol` | Append-only companion registry with full digest identity, writer control and event evidence |
| `tests_v2/test_v8_recovery_evidence.py` | Evidence and host tamper fixture qualification |
| `tests_v2/test_v8_recovery_verifier.py` | Durable transition coverage, restart, concurrency and approved wall-clock windows |
| `test_v2/RecoveryRegistryV2.test.js` | Registry authorization, receipt, identity and append-only contract tests |
| `docs_v2/V8_SLICE_2_REPORT.md` | Timing, enrollment, transitions, dataset candidates, qualification and Slice 3 integration inventory |
| `baseline/v8-slice1/` | Preserved original scoring coverage, test receipts and sanitized initial-failure evidence |
| `baseline/v8-slice2/` | Python, wall-clock, contract and frozen-manifest evidence |

## Sprint V8 Slice 3

| Path | Purpose |
| --- | --- |
| `cf_v2/recovery_migration.py` | Atomic additive outbox schema, pinned destination, and verified hold-on-restore SQLite copies |
| `cf_v2/recovery_outbox.py` | Eligibility, fenced transaction processing, recurrence coordination and canonical lifecycle |
| `cf_v2/recovery_transport.py` | Disposable loopback registry signer, receipt and event reconciliation |
| `cf_v2/recovery_api.py` | Scoped read-only recovery and confirmation view |
| `tests_v2/test_v8_recovery_outbox.py` | Atomic handoff, restart, worker, authorization, retry and reorganization checks |
| `tests_v2/test_v8_recovery_api_migration.py` | Scoped gateway authorization, old-schema upgrade and verified guarded restoration |
| `integration_v2/test_v8_recovery_local.py` | Local-chain outcome matrix, ambiguous acknowledgement, actual reorganization and receipt capture |
| `docs_v2/V8_SLICE_3_REPORT.md` | Implementation results, mapping proposal and remaining operational and qualification gates |
| `baseline/v8-slice3/` | Focused and local-chain results, retained intermediate failures, coverage and integrity receipts |

## Sprint V8 final qualification

| Path | Purpose |
| --- | --- |
| `tests_v2/test_v8_host_projection.py` | Fixture-only authenticated journal scoring and fail-closed evidence tests |
| `scripts_v2/v8_stateful.py` | Fixed-seed stateful recovery and outbox qualification with an independent oracle |
| `integration_v2/test_v8_final_faults.py` | Actual loopback outage, restored hold and deep-reorganization receipt history |
| `docs_v2/V8_DATASET_DECISION.md` | Bounded source compatibility findings and separate SSH detector authorization proposal |
| `docs_v2/V8_GATE_REPORT.md` | Candidate-bound qualification evidence and owner decision gate |
| `baseline/v8-final/` | Candidate-specific focused, timing, property, chain and regression receipts |
| `baseline/v8-final/run-local-lanes.sh` | Isolated cumulative and 300-second V2 rerun launcher with separate receipts per lane |
| `baseline/v8-final/summarize-property.cjs` | Per-seed receipt verification and generated-operation, fault and budget totals |
| `baseline/v8-final/run-property.sh` | Fixed-seed launcher with separate run directories and a durable campaign timing receipt |
| `baseline/v8-final/test_host_enrollment_scope.py` | Supplemental journal tests for signed observations outside deployment or asset enrollment |
| `baseline/v8-final/local_boundary_matrix.py` | Isolated-chain checks for concurrent workers, recurrence before send and conflicting RPC views |
| `docs_v2/V8_OWNER_DECISION_REPORT.md` | Owner suspension exception, bounded SSH feasibility findings and remaining qualification decisions |
| `baseline/v8-final/phase-a/inspect_hornet.py` | Bounded research collector emitting aggregate CTU Zeek file and schema evidence |
| `baseline/v8-final/phase-a/ctu-hornet-v1.json` | Initial availability, integrity, schema and exclusion records for the 21 preregistered hours |
| `baseline/v8-final/phase-a/ctu-hornet-v1-retry.json` | Follow-up evidence for the eight strata or files affected by transient publisher timeouts |
| `docs_v2/V8_FINAL_DATASET_FEASIBILITY.md` | CTU metadata findings, alternative cohort feasibility and January 10 owner options |
| `baseline/v8-final/ctu-hornet-final-inventory.json` | Directory-only evidence for all 195 inspected CTU dates and the 112 exact file pairs |
| `baseline/v8-final/inspect_ctu_final_inventory.py` | Bounded publisher directory inventory that requests no observation files |
| `docs_v2/V8_GENUINE_OPERATIONAL_VALIDATION.md` | Separately tracked future gate for genuine incident distribution and affected requalification |
| `baseline/v8-final/hosted-v8.sh` | Controlled milestone candidate submission and exact-SHA check verification |
| `baseline/v8-final/65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f/hosted/` | PR #8 identity, merge-tree verification, hosted check snapshots and workflow evidence |

V8's controlled experimental milestone approval is recorded at `v2-V8-approved`. The tag identifies the approval record for implementation `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f` and qualification evidence `287b8290f5e13f5d26e62884b76f8ab47a12da59`. Genuine operational validation remains a separate gate. [Approval and acceptance matrix](docs_v2/V8_GATE_REPORT.md) · [Deferred qualification](docs_v2/V8_GENUINE_OPERATIONAL_VALIDATION.md)

## Sprint V9 Slice 1

| Path | Purpose |
| --- | --- |
| `docs_v2/V9_ARCHITECTURE_PROPOSAL.md` | Proposed transaction proxy, rule and ABI tables, approvals, decision evidence and numerical qualification budgets |
| `docs_v2/ADR-V2-006-TX-FIREWALL-FAILURE.md` | Proposed per-failure behavior for monitor and enforce, RPC scope and recovery authority |

## Sprint V9 Slice 2

| Path | Purpose |
| --- | --- |
| `cf_v2/tx_firewall/__init__.py` | Local transaction observation package |
| `cf_v2/tx_firewall/launch.py` | Default-off loopback monitor launcher and deployment enrollment |
| `cf_v2/tx_firewall/proxy.py` | Bounded JSON-RPC transport and redacted provisional monitor observations |
| `cf_v2/tx_firewall/decoder.py` | Managed and signed transaction envelope decoding and chain checks |
| `cf_v2/tx_firewall/abi_registry.py` | Runtime-bound ABI registrations and supported token operations |
| `tests_v2/test_v9_proxy.py` | RPC, monitor, isolation, failure and disposable Web3/Hardhat checks |
| `tests_v2/test_v9_decoder.py` | Signed and managed format, ABI and unsupported interaction checks |
| `docs_v2/V9_SLICE_2_REPORT.md` | Exact implementation, local usage, qualification and limitations |
| `baseline/v9-slice2/focused-1.log` | Initial focused run with the retained monitor gap fixture failure |
| `baseline/v9-slice2/focused-2.log` | Final focused run with coverage and elapsed evidence |
| `baseline/v9-slice2/protected.log` | Independent verification of both 107-file protected baselines |

## Sprint V9 Slice 3

| Path | Purpose |
| --- | --- |
| `cf_v2/tx_firewall/rules.py` | Approved firewall recommendations, role checks and read-only V6 matching |
| `cf_v2/tx_firewall/rate_limit.py` | Concurrency-safe rolling source accounting and clock high-water mark |
| `cf_v2/tx_firewall/simulation.py` | Bounded pinned-state simulation and exact allowance read |
| `cf_v2/tx_firewall/journal.py` | Atomic monitor decisions and rate accounting with verifiable local history |
| `tests_v2/test_v9_rules.py` | Independent rule oracle, rate concurrency, simulation, journal and monitor checks |
| `docs_v2/V9_SLICE_3_REPORT.md` | Exact implementation, focused results and owner review checkpoint |
| `baseline/v9-slice3/focused-1.log` | Retained initial SQLite writer contention result |
| `baseline/v9-slice3/focused-2.log` | Passing rerun with fixture connection warnings |
| `baseline/v9-slice3/focused-3.log` | Final focused run, coverage and elapsed evidence |
| `baseline/v9-slice3/protected.log` | Postflight verification of both 107-file protected baselines |

## Sprint V9 Slice 4

| Path | Purpose |
| --- | --- |
| `cf_v2/tx_firewall/policy.py` | Versioned, scoped policy recommendations and action schemas |
| `cf_v2/tx_firewall/approval.py` | Signed approval tokens, durable redemption and journaled lifecycle |
| `cf_v2/tx_firewall/api.py` | Protected approval routes, exact V8 evidence reader and Telegram delivery |
| `cf_v2/gateway/policy_dashboard.js` | Same-origin approval review and deliberate confirmation |
| `tests_v2/test_v9_policy.py` | Independent policy and evidence threshold fixtures |
| `tests_v2/test_v9_approval.py` | Token, concurrency, journal, dashboard and Telegram fixtures |
| `docs_v2/V9_SLICE_4_REPORT.md` | Exact implementation, focused results and owner review checkpoint |
| `baseline/v9-slice4/focused-1.log` | Retained initial dashboard fixture and contention failures |
| `baseline/v9-slice4/focused-2.log` | Retained contention result after fixture and writer-section correction |
| `baseline/v9-slice4/focused-3.log` | Final focused result, coverage and concurrency breakdown |
| `baseline/v9-slice4/protected.log` | Postflight verification of both 107-file protected baselines |
| `baseline/v9-slice4-remediation/reproduced.log` | Deterministic freshness failure on the rejected Slice 4 implementation |
| `baseline/v9-slice4-remediation/focused-1.log` | Original focused suite and deterministic remediation regressions |
| `baseline/v9-slice4-remediation/protected.log` | Postflight verification of both protected baselines after remediation |

## Sprint V9 Slice 5 architecture review

| Path | Purpose |
| --- | --- |
| `docs_v2/V9_SLICE_5_ARCHITECTURE_PROPOSAL.md` | PolicyLedger, guardian, worker consistency, and qualification proposal awaiting owner authorization |

## Sprint V9 Slice 5 controlled implementation

| Path | Purpose |
| --- | --- |
| `contracts_v2/PolicyLedger.sol` | Additive ordered policy-decision commitments |
| `contracts_v2/fixtures/V9PauseFixture.sol` | Disposable pause roles and allowance fixtures |
| `cf_v2/tx_firewall/migration.py` | Atomic staging, migration, audit guards and backlog status |
| `cf_v2/tx_firewall/anchor.py` | Scoped anchoring transport and canonical worker reconciliation |
| `cf_v2/tx_firewall/guardian.py` | Read-only wallet authority validation and fixture pause capability |
| `tests_v2/test_v9_journal.py` | Deterministic staging, worker failure and migration fixtures |
| `test_v2/PolicyLedger.test.js` | Ledger and guardian role tests |
| `integration_v2/test_v9_local.py` | Actual local-chain reconciliation, authority and timing checks |
| `scripts_v2/v9_cumulative.coveragerc` | V1–V8 scope for the V9 cumulative gates |
| `baseline/v9-experimental/sql-scope-myb4dq3t/` | SQL and cumulative-scope successor preflight receipts |
| `scripts_v2/qualify_v9.sh` | V9 controlled experimental qualification tooling |
| `scripts_v2/v9_decoder_fuzz.py` | V9 controlled experimental qualification tooling |
| `scripts_v2/v9_experimental_stateful.py` | V9 controlled experimental qualification tooling |
| `tests_v2/test_v9_experimental_oracle.py` | V9 controlled experimental qualification tooling |
| `integration_v2/test_v9_experimental_chain.py` | V9 controlled experimental qualification tooling |
| `integration_v2/test_v9_experimental_matched.py` | V9 controlled experimental qualification tooling |
| `baseline/v9-experimental/preflight-myb2pglq/` | V9 experimental qualification preflight receipts |
| `baseline/v9-experimental/campaign-20261231-myb383h6/` | Registered V9 experimental campaign evidence, including failed cumulative gates |
| `baseline/v9-experimental/successor-20261231-myb4fxhv/` | Successor qualification receipts and failed concurrency-1 matched gate |
| `baseline/v9-experimental/closure-mybc1aff/` | Experimental closure integrity and exact-candidate hosted receipts |
| `baseline/v9-experimental/dependency-mybcml70/` | Dependency audit, compatibility checks, protected verification and successor hosted receipts |
| `baseline/v9-experimental/sqlite-contention-mybdbd8z/` | Bounded V7 heartbeat contention probe and evidence |
| `tests_v2/test_v7_heartbeat_contention.py` | Deterministic V7 heartbeat read retry regressions |
| `baseline/v9-experimental/heartbeat-amendment-mybdgkja/` | V7 heartbeat amendment, protected verification and exact-candidate hosted receipts |
| `docs_v2/V9_GATE_REPORT.md` | Completed controlled experimental milestone, exact qualification evidence and owner approval at `v2-V9-experimental-approved` |
| `docs_v2/V9_SLICE_5_REPORT.md` | Implementation and focused qualification disposition |
| `baseline/v9-slice5/workspace.txt` | Isolated Hardhat workspace identity |
| `baseline/v9-slice5/contracts-1.log` | Retained full temporary filesystem failure |
| `baseline/v9-slice5/contracts-2.log` | Retained command-option failure after compile |
| `baseline/v9-slice5/contracts-3.log` | Retained shell command terminator failure |
| `baseline/v9-slice5/contracts-4.log` | New contract and guardian fixture results |
| `baseline/v9-slice5/contracts-5.log` | Combined contract regression with Merkle vectors |
| `baseline/v9-slice5/focused-1.log` | Initial workspace and batching fixture failures |
| `baseline/v9-slice5/focused-overhead-first-summary.md` | Recovered first executable timing receipt summary |
| `baseline/v9-slice5/focused-2.log` | Expanded regression and second timing failure |
| `baseline/v9-slice5/focused-3.log` | Final candidate regression, coverage and performance failure |
| `baseline/v9-slice5/protected.log` | Postflight verification of the two 107-file manifests |

## Sprint V9 Slice 5 performance remediation

| Path | Purpose |
| --- | --- |
| `scripts_v2/v9_anchor_profile.py` | Phase timing and diagnostic idle control for the original overhead fixture |
| `baseline/v9-slice5-remediation/baseline-0f5b28e500154b888d91e253d2434cd1.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/contracts-host.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/contracts.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/coverage.json` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/full-host.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/full.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/protected-after.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/protected-before.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/readiness.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/registration.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-1-host.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-1.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-2-host.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-2.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-3-host.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-3.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-4-host.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-4.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-5-host.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/repeat-5.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/run.sh` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17-b/setup.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17/run.sh` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-20261231-myb1ir17/setup.log` | Controlled Slice 5 qualification evidence or runner |
| `baseline/v9-slice5-remediation/controlled-preflight-ed36e489bdc342e8904e6181c8f49838.log` | Controlled qualification preflight power and integrity receipt |
| `baseline/v9-slice5-remediation/candidate-profile-4549fa7f50dc4c29896b1405b2c3f477.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/contracts-e91ef210dd2d4435a21d01f51edcf140.log` | Isolated contract regression |
| `baseline/v9-slice5-remediation/final-repeat-1-51feba30e47e4b31b560669129f9e826.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/final-repeat-2-9c9db0c0325b4a73a264ecdd9a0de9b3.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/final-repeat-3-e01c53d7e5ad45d79b95c7ee61878876.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/final-repeat-4-d410465ca08446c58a83c3da9aa01680.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/final-repeat-5-b5997bd762b84c88b395cc9bdcb64f51.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/focused-aef24f03645a40688257dafbaa05cc70.log` | Focused worker regression |
| `baseline/v9-slice5-remediation/full-8a156062fb444a44aeefab2a981e0c76.log` | Full Slice 5 Python qualification attempt |
| `baseline/v9-slice5-remediation/idle-control-3d4137dfe4cd455a9a23cf269db8cf7d.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/profile-ac81c919445d47b39a6357f68c078f5d.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/profile-d2cf102f0f554759b14f0448961e5fe6.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/protected-a914923e4fb14cc99c43ffb76ebd9e34.log` | Protected manifest read-back |
| `baseline/v9-slice5-remediation/recovered-original-tool-excerpt.txt` | Recovered original tool-output excerpt |
| `baseline/v9-slice5-remediation/repeat-1-db9d68db85cc4e66b9166ccd20fac2fa.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/repeat-2-14e82522eabd45518bb8b1fe8c13f452.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/repeat-3-ea968da8038d454b8dcf524bca68436f.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/repeat-4-0a1bd549b8e8449c9996a58027b91637.log` | Independent timing or profiling receipt |
| `baseline/v9-slice5-remediation/repeat-5-0bddba0b354e4c5db9339eb076695746.log` | Independent timing or profiling receipt |

## Sprint V9 Slice 5 second performance remediation

| Path | Purpose |
| --- | --- |
| `baseline/v9-slice5-remediation/diagnostic-full-c9ac1e5524f6457eb2ab032a7b3b2946.log` | Controlled phase timing |
| `baseline/v9-slice5-remediation/diagnostic-idle-d7e88295a06643c5948c64c9a690e64e.log` | Controlled phase timing |
| `baseline/v9-slice5-remediation/diagnostic-isolated-064288324f7f4140a3cccdb485928df6.log` | Controlled phase timing |
| `baseline/v9-slice5-remediation/second-contracts-0af536a6e3834bca927699baf0dfc7b4.log` | Contract regression |
| `baseline/v9-slice5-remediation/second-focused-c91e2628609d4de28767b44f5136b569.log` | Focused worker and replay regression |
| `baseline/v9-slice5-remediation/second-full-a4f73b0e52af4a79b093a850cff72222.log` | Complete Slice 5 Python run |
| `baseline/v9-slice5-remediation/second-protected-d3a27403fefa41019954d1d7e457948b.log` | Protected-file read-back |
| `baseline/v9-slice5-remediation/second-repeat-1-1d0aaef449014bad8c29521dd6f88550.log` | Independent latency repeat |
| `baseline/v9-slice5-remediation/second-repeat-2-1143d50308b24d6983e3f202f7bb6d3a.log` | Independent latency repeat |
| `baseline/v9-slice5-remediation/second-repeat-3-4c4de68793a743e3bc216e458d7fc98e.log` | Independent latency repeat |
| `baseline/v9-slice5-remediation/second-repeat-4-705ad4ae1cf44406a04786eb686be21e.log` | Independent latency repeat |
| `baseline/v9-slice5-remediation/second-repeat-5-d64000445fe54901869fbd8208fc398b.log` | Independent latency repeat |

## Sprint V9 Slice 5 third stability review

| Path | Purpose |
| --- | --- |
| `baseline/v9-slice5-remediation/third-contracts-579d76e50f85448fb6a0fb444ecdcf1c.log` | Combined contract regression |
| `baseline/v9-slice5-remediation/third-diag-1-b364dddd727349bd9e8a88d304e1d566.log` | Instrumented stability comparison |
| `baseline/v9-slice5-remediation/third-diag-2-3c14a4251c0b40eabbe85f2e9bdaf118.log` | Instrumented stability comparison |
| `baseline/v9-slice5-remediation/third-diag-3-0aa4946ccbf445be9fc6b8442e2404fd.log` | Instrumented stability comparison |
| `baseline/v9-slice5-remediation/third-diag-4-73183f8bcbd04b53a8fe86b740e3ad80.log` | Instrumented stability comparison |
| `baseline/v9-slice5-remediation/third-full-fe3748335b514df688315dfab08d6fc4.log` | Full uninstrumented Python run |
| `baseline/v9-slice5-remediation/third-idle-59d363921d664797a5b8927791420e86.log` | Instrumented idle control |
| `baseline/v9-slice5-remediation/third-protected-41ceedb72fcd49fe9f9c1a65420e0beb.log` | Protected baseline read-back |
| `baseline/v9-slice5-remediation/third-repeat-1-0e14eee7385b4d908c52b504752aea04.log` | Independent uninstrumented timing repeat |
| `baseline/v9-slice5-remediation/third-repeat-2-cb08210de48044aa8a2911c52628a158.log` | Independent uninstrumented timing repeat |
| `baseline/v9-slice5-remediation/third-repeat-3-4ca469f6ae5245e4bd1b24e742d80bb0.log` | Independent uninstrumented timing repeat |
| `baseline/v9-slice5-remediation/third-repeat-4-c816ba5b7aab4879a5101040b4d783fe.log` | Independent uninstrumented timing repeat |
| `baseline/v9-slice5-remediation/third-repeat-5-527397ddf2cd4f2c9e0b0546baf6a3ee.log` | Independent uninstrumented timing repeat |

## V2 original completion branch

| Path | Purpose |
| --- | --- |
| `cf_v2/tx_firewall/enforce.py` | Signed deployment authorization and fail-closed disposable transaction screening |
| `cf_v2/tx_firewall/loopback_http.py` | Loopback HTTP protocol with immediate writes for small JSON responses |
| `cf_v2/tx_firewall/dispatch.py` | Redacted Ethereum transaction witnesses and canonical dispatch recovery |
| `cf_v2/tx_firewall/operations.py` | Local guardian pause and wallet revocation with durable action reservation |
| `contracts_v2/fixtures/V9NFTFixture.sol` | Disposable ERC-721 token and NFT operator authorization fixtures |
| `integration_v2/test_v9_enforce.py` | Controlled Hardhat enforcement, actions, journal failure and concurrent submission evidence |
| `integration_v2/test_v9_original_diagnostic.py` | Bounded matched-latency diagnostic using the approved workloads |
| `docs_v2/V2_ORIGINAL_COMPLETION.md` | Working requirement inventory, local operating scope and resumable checkpoint |
| `baseline/v2-original-completion/` | Preflight, local gate and diagnostic receipts |
| `baseline/v2-original-completion/verify-checkpoint.sh` | Reconstruct both protected baselines and run the redacted security scans on a frozen commit |
| `baseline/v2-original-completion/verify-node-install.sh` | Verify a clean locked npm installation in an isolated Ubuntu directory |
| `baseline/v2-original-completion/qualify-successor.sh` | Exact-candidate local lane runner under the original cgroup limits |
| `baseline/v2-original-completion/verify-cumulative-receipt.cjs` | Independent reusable validation of both completed cumulative lane receipts |
| `baseline/v2-original-completion/trace_matched_boundaries.py` | One instrumented matched workload for client, proxy and node latency attribution |
| `baseline/v2-original-completion/inspect-response-socket.py` | Untimed inspection of effective loopback TCP options |
| `baseline/v2-original-completion/inspect-matched-drain.py` | Read-only summary of the retained matched-run anchor journal and outbox |
| `baseline/v2-original-completion/trace-matched-decisions.py` | Correlates requests, journal outcomes and worker counts in one instrumented anchoring arm |
| `baseline/v2-original-completion/decision-reproduction-ab55ea3/` | Durable receipts for the missing-decision investigation and accounting regression |
| `baseline/v2-original-completion/summarize-matched-attempt.py` | Read-only evaluation of recorded matched latency, decision counts and finality receipts |
| `baseline/v2-original-completion/registered-6215550/` | Registration and raw receipts for the one matched concurrency-1 attempt |
| `baseline/v2-original-completion/run-enforce-readiness.sh` | Runs one instrumented enforce and matched readiness repetition under the approved resource envelope |
| `baseline/v2-original-completion/enforce-matched-readiness/` | Enforce workload preflight and matched boundary measurements |
| `baseline/v2-original-completion/trace-final-components.py` | One matched-size observation of enforcement and anchor stage costs |
| `baseline/v2-original-completion/final-components-78f324d/` | Component timing, affected regression and corrected readiness receipts |
| `docs_v2/V9_CONTROLLED_FUNCTIONAL_QUALIFICATION.md` | Candidate selection and verified controlled functional release gates |
| `docs_v2/V9_CONTROLLED_FUNCTIONAL_APPROVAL.md` | Owner decision, release tag and accepted original requirement limitations |
| `baseline/v2-original-completion/qualification-ab55ea3/` | Exact-candidate cumulative equivalence, focused, hosted and matched receipts |
