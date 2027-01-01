# V9 Slice 3 qualification report

**V9 SLICE 3 COMPLETE — AWAITING OWNER REVIEW**

Implementation `037c9a16511bf18ffd7e4bfec69f3d98e29a6931`. The final focused run used `6a6b99ed05fadda6043ceb72d37c4aa7298893f0`, which closes test fixture SQLite connections. Verified planning commit `a945f87cc3c869cae30896805b28b99952471082`, Slice 2 implementation `b3a1b6a624a6431c7c72b04191b68499641837a8` and its 126-pass receipt, V8 approval `b5f1e0cdf2150faf646bcc4b5290eb2ee3dadb40` and annotated tag object `5e8393ed6473dbb40163ebc6d5bb318b6712142f`. V8 genuine operational validation remains deferred. [Slice 2 report](V9_SLICE_2_REPORT.md) · [V8 operational backlog](V8_GENUINE_OPERATIONAL_VALIDATION.md)

## Rule coverage and expected outcomes

The focused fixtures use independent expected verdicts, ordered reasons and evidence faults. The IDs, reasons, thresholds and precedence follow the approved 15-row table. The highest severity wins. The earliest reason at that severity is primary, and all contributing matches are retained. A missing required check can leave the recommendation unset or accompany a known warning or block. Actual monitor outcomes are recorded as `observed_only` with separate upstream transport outcomes.

| Rule | Reason | Verified oracle outcome |
| --- | --- | --- |
| FW01 | `DENYLIST_MATCH` | Denylisted role blocks, including a spender enrolled on both lists. |
| FW02 | `TARGET_NOT_ALLOWLISTED` | Strict target membership missing gives block. |
| FW02 | `SPENDER_NOT_ALLOWLISTED` | Strict spender membership missing gives block, including on a zero-allowance operation. |
| FW02 | `RECIPIENT_NOT_ALLOWLISTED` | Strict recipient membership missing gives block. |
| FW03 | `UNLIMITED_ALLOWANCE_UNKNOWN` | Unknown spender at uint256 maximum gives block, including a verified post-increase amount. |
| FW03 | `UNLIMITED_OPERATOR_UNKNOWN` | Unknown all-token operator grant gives block. Disabling the grant is a benign control. |
| FW04 | `OVERSIZED_ALLOWANCE_UNKNOWN` | Finite allowance above its raw cap gives block. At cap and zero are benign. A missing cap or post-increase allowance leaves evidence incomplete. |
| FW05 | `LOOKALIKE_RECIPIENT` | V6 two-ended match gives warn. Exact references and one-ended matches are benign under this rule. Missing references leave evidence incomplete. |
| FW06 | `NATIVE_VALUE_LIMIT` | Above the wei cap gives block. Exact cap is benign. |
| FW06 | `TOKEN_VALUE_LIMIT` | Above the asset's base-unit cap gives block. Exact cap is benign. NFT IDs stay identifiers. |
| FW07 | `SOURCE_RATE_LIMIT` | With limit four, attempts one through four are benign and attempt five and later block. |
| FW08 | `SIMULATION_REVERT` | Attributable revert gives warn. |
| FW08 | `SIMULATION_NEGATIVE_RESULT` | ABI boolean false gives warn. |
| FW08 | `SIMULATION_INCONCLUSIVE` | Optional incomplete simulation gives warn. Required failed simulation records `SIMULATION_REQUIRED` and cannot produce an allow recommendation. |
| FW00 | `NO_RULE_MATCH` | Complete benign evidence gives allow. |

The 18 focused FW03 cases covered allowlisted spenders/operators across three operations and six amounts. They preserved independent denylist, value, rate and enrollment evidence. A combined fixture retained both denylist matches and the strict allowlist, value, rate and revert hits in approved order. Its primary reason was `DENYLIST_MATCH`.

## Durability, simulation and monitor routing

- Eight concurrent writers committed distinct counts 1–8 in journal order, with four allows followed by four block recommendations. Restart preserved the count and charged a retransmission separately. A second source received an independent count. Fixtures tested the exclusive 60-second cutoff and forward and backward clock faults. A duplicate decision insert rolled back the corresponding rate increment. The local journal verified canonical linked digests, detected a modified head, refused a scope change and reversed an empty schema.
- A disposable loopback Hardhat chain returned a successful native `eth_call`. The journal committed the sampled block and simulation result with local, unanchored status. Fixtures checked timeout, false, revert, invalid returns, and exact allowance addition and overflow. A reorganization after simulation invalidated the simulation sample and retained an independently known denylist block recommendation. Simulation samples normalized top-level inputs against previously observed state. It cannot establish future execution, exact node signing defaults, future ordering or nested effects.
- Authenticated monitor submissions reached the upstream while simulation waited. A full observation queue and a held journal writer produced explicit gaps, with no record assigned durable status on journal failure. Local hashing and checks ran independently of forwarding. Configured durable observations preserve a tagged hash chain and mode, scope, rule, reason and outcome metadata. Raw signing material and calldata stay outside the journal. Local verification depends on a trusted head to detect complete truncation or rewrite.
- Existing enrollment remains valid. Optional `principal` selects the enrolled source identity, `journal` names a dedicated local SQLite file and `rules` supplies the versioned role lists, strict roles, raw allowance/token limits, wei limit, source limit, simulation mode and V6 reference snapshot. Missing policy or journal is explicit in monitor health and never prevents forwarding. Deploy with a private, disposable node and an operator-controlled journal on storage that honors SQLite WAL durability. Preserve WAL with the database or use SQLite's backup mechanism.

## Test receipts and owner review

| Run | Result | Evidence |
| --- | --- | --- |
| First focused run | 66 passed, 1 failed, exit 1, 10.71 s | Eight independent SQLite writer connections hit `database is locked` at the 100 ms admission bound. Retained the failure. Added single-process writer serialization, kept SQLite's remaining admission deadline for external contention and removed per-connection close checkpoints while retaining periodic WAL checkpoints. [First run](../baseline/v9-slice3/focused-1.log) |
| First rerun | 68 passed, 0 failed, 0 skipped, exit 0, 10.02 s | The eight-writer sequence passed. Python emitted resource warnings for fixture read connections. The fixture was updated to close those connections explicitly. [Rerun](../baseline/v9-slice3/focused-2.log) |
| Final focused run | 68 passed, 0 failed, 0 skipped, exit 0, 9.64 s | 301 of 323 statements covered (93.19%) across the four new core modules. The eight-writer sequence passed. One existing Starlette TestClient deprecation warning remained. The final concurrency and latency budgets remain to be measured, particularly under external journal contention. [Final run](../baseline/v9-slice3/focused-3.log) |
| Protected baselines | Original 107/107 and corrected 107/107 before and after | Independently hashed both reconstructed manifests. Protected paths, manifests, editor fixtures and existing V2 contracts matched V8 approval. [Postflight](../baseline/v9-slice3/protected.log) |

Preflight checked the existing WSL2 environment, Python 3.14.4, SQLite 3.46.1, pytest 9.2.0, Node 22.22.1 and decoder imports. The established disposable fixture ran without contract compilation or TypeChain generation. Existing Slice 2 receipts were reused for the accepted Slice 2 scope. The approved final workload and numerical thresholds remain in effect. This focused campaign supplies no production readiness or final latency evidence.

The dedicated launcher still defaults to off and refuses enforce activation. Policy execution, approval, on-chain evidence and guardian actions remain outside this slice. Verify the carried-forward V3 critical anchoring clarification against the approved ADR before Slice 5. V8 genuine operational validation remains deferred. Slice 4 requires explicit owner authorization. [Architecture](V9_ARCHITECTURE_PROPOSAL.md) · [Failure ADR](ADR-V2-006-TX-FIREWALL-FAILURE.md)
