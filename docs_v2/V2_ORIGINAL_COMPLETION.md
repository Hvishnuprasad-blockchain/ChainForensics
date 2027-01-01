# ChainForensics V2 original completion checkpoint

The completion branch starts at approval commit `7026d34cd9d0f2cc43f19ec77cf1a95d573fa462`. The qualified experimental runtime is `a1ab472b17c9a77f51ccfc05c30efbe2a19b32f0`, with evidence at `3fb2045b66b8ce8b496b021789dc9cf278e38831`. No final successor campaign is registered.

The owner confirmed that the standalone original master specification is unavailable and designated the session brief, approved V8 and V9 architecture, ADRs, gate reports, [progress](PROGRESS.md) and [repository map](../REPO_MAP.md) as the working requirements. Seven of the 17 working groups have evidence sufficient to close their documented scope. Ten remain open for the successor, including gates with historical experimental results. A total against the unavailable standalone specification remains unverified.

| Established requirement | Baseline disposition | Source and evidence |
| --- | --- | --- |
| Default-off behavior, monitor forwarding, JSON-RPC framing and enrolled method boundary | Implemented and qualified | `cf_v2/tx_firewall/launch.py`, `proxy.py`, V9 focused and golden API receipts |
| Managed and signed transaction decoding, registered ABI and generated decoder cases | Implemented and qualified | `decoder.py`, `abi_registry.py`, 20,000 historical unique inputs |
| Policy conflicts, rule precedence, rate accounting, simulation and decision oracle | Implemented and qualified for monitor | `rules.py`, `rate_limit.py`, `simulation.py`, historical focused and 19,200 stateful cases |
| Enforce startup and dispatch for authorized, denied, malformed, unsupported and dependency-fault cases | Implemented with focused controlled evidence | `launch.py`, `enforce.py` and `test_v9_enforce.py`. Positive managed and raw writes, read RPC, known blocks, unsupported and malformed submissions and journal admission failure exercised |
| Deployment authorization, generation fence, durable intent, upstream outcomes and recovery hold for enforcement | Partially implemented | `enforce.py`, `journal.py`, and `anchor.py` record the signed scope, authorization generation, dispatch intent and outcome, and latched backlog. Crash and ambiguous client dispatch operator reconciliation still requires qualification |
| Issue, verify, expire and atomically consume signed approvals, reject replay and conflicts | Implemented and qualified for the existing workflow | `approval.py`, historical focused and 32 redemption races. A consumed approval gated the successor ERC-20 revocation |
| Guardian pause and separation from administrator authority | Implemented with focused controlled evidence | `operations.py` executes the enrolled capability. Actual-chain pause and expired grant rejection passed. Existing disposable chain tests cover role isolation |
| Authorized wallet revocation and rejection of unauthorized operational actions | Partially implemented | Authorized ERC-20 zeroing, missing and stale approval rejection and duplicate action rejection exercised. ERC-721 token and NFT operator encodings require actual-chain qualification |
| Time-limited broader block | Partially implemented | `policy.py` and `approval.py` define and bind the scoped action and window. Applying the approved window at dispatch remains open |
| PolicyLedger, local evidence, anchor outbox, canonical reconciliation, forks and critical/ordinary finality | Implemented and qualified for the experimental scope | `migration.py`, `anchor.py`, `PolicyLedger.sol`, V9 local-chain and finality receipts. Enforce integration remains open |
| Recovery verification, durable multi-check, confirmation, freshness, escalation and synthetic host/wallet incidents | Implemented with controlled evidence | V8 gate and the successor recovery lane checked synthetic host evidence, verifier and outbox behavior, restart, outage and deep reorganization. A separate wall-clock run passed the 75-second scheduler fixture and 12 measured recovery attempts |
| Genuine V8 incident distributions and operational validation | Deferred | V8 genuine operational gate requires a provenance-qualified documented incident cohort and independent labels |
| Focused anchor p95, monitor median/p95/p99/max and matched anchor p95/p99 | Failed performance requirements | V9 gate records `21.369/15`, `53.991/10`, `83.259/25`, `173.012/50`, `662.811/150`, `39.871/15`, `82.226/40` ms, measured against limits |
| Matched simulation and concurrency-1 workload | Implemented and partially qualified | Historical simulation passed at concurrency 1. Enforce has no matched evidence |
| Matched concurrency 8 and original enforce-specific workload | Implemented but unqualified for the original gate | The focused successor exercised eight overlapping clients and verified four canonical writes and zero denied writes. The original matched concurrency-8 qualification remains open |
| Historical cumulative lanes, coverage, protected manifests, SQL safety, dependency audits and seven hosted checks | Implemented and qualified for the approved experimental candidate | V9 gate records 87.32% original, 87.34% corrected and 107/107 for each manifest. The authorized V7 heartbeat delta is separately pinned |
| Exact successor security, cumulative regression, coverage and hosted qualification | Deferred | Requires a frozen implementation candidate and applicable original campaigns |

## Controlled operation

The normal launch command is `python -m cf_v2.tx_firewall.launch --enrollment <path>`. With `V2_TX_FIREWALL=enforce` and `CF_V9_DISPOSABLE_ENFORCE=1`, the listener checks a dedicated loopback Hardhat node on chain 31337, its enrolled genesis and its managed accounts. The approved enrollment JSON adds `policy_ledger` with its ABI, address, administrator, writer and runtime SHA-512. The operator supplies the isolated writer signer through `CF_V9_POLICY_LEDGER_WRITER_KEY`, the pinned Ed25519 verifier through `CF_V9_OWNER_PUBLIC_KEY` as raw public-key hex, and the signed authorization file through `CF_V9_OWNER_GRANT`. The authorization payload binds audience `chainforensics-v9-disposable-enforce`, scope `screen_submission`, the `enrollment_digest` of that JSON, a positive `generation` and Unix `expires`. Changing enrollment or generation requires a fresh signed authorization and an audited startup transition. Removing the grant holds screened dispatch.

The internal `ControlledActions` entry points take the active enforce proxy, the existing approval workflow and authority reviewer, and a separate signed `controlled_operations` scope binding `operations_digest`. A trusted local operator can call `revoke` using a consumed proposal or `pause` using an enrolled guardian mapping. The guardian key is separate from enrolled senders and the anchor writer. Wallet revocation uses the ordinary screened route. Tests use exclusively disposable node accounts and contracts.

## Successor gate

Implementation candidate `fd38624c218c076900035f1d29146e85eeab5bda` is the local checkpoint. The matched readiness pilot used concurrency 1, the established 50/25/25 workload, 50 excluded warmups and 400 timed requests in each of three arms. Monitor and anchoring each recorded 224 canonical submissions and zero journal gaps, and the anchoring arm finalized all 224 decisions. No request in either measured proxy arm returned an error. The pilot receives zero final qualification credit. [Timing receipts](../baseline/v2-original-completion/diagnostic-fd38624/summary.json)

| Latency gate | Diagnostic ms | Original limit ms | Disposition |
| --- | ---: | ---: | --- |
| Focused anchoring p95 | 13.107 | 15 | Passed the focused probe this run |
| Matched monitor median | 53.111 | 10 | Failed readiness |
| Matched monitor p95 | 65.484 | 25 | Failed readiness |
| Matched monitor p99 | 84.158 | 50 | Failed readiness |
| Matched monitor maximum | 172.802 | 150 | Failed readiness |
| Matched anchoring p95 | 37.292 | 15 | Failed readiness |
| Matched anchoring p99 | 82.719 | 40 | Failed readiness |

Monitor added median latency ranged from 52.331 to 55.455 ms across read, managed send and raw send requests. Anchoring added p95 ranged from 29.754 to 38.889 ms across those methods. The earlier tagged timing study found increased pre-send and scheduler delay and no supported affinity change. This run reproduced the readiness shortfall across all three methods. It supports no targeted runtime correction on its own. [Historical attribution](../baseline/v9-slice5-remediation/attribution-20261231-myb25k3v/comparison.txt)

The two historical manifests independently verified 107/107 against the implementation checkpoint. The recorded V8 protected-history delta is the authorized V7 heartbeat amendment, unchanged from the experimental approval. The checkpoint's redacted Git history and canonical tree scans each reviewed nine historical findings with zero unresolved. All four dependency audits exited zero, and the npm audit reported zero findings. The clean locked npm installation loaded Hardhat 3.18.0. [Protected and security receipts](../baseline/v2-original-completion/integrity-fd38624.log)

The final matched concurrency-8 run, full successor cumulative lanes, and exact-candidate hosted checks remain gated by performance readiness and the remaining action and reconciliation requirements. Both cumulative coverage percentages and all seven hosted checks belong to the experimental approval. The genuine V8 incident cohort, independent ground truth and any future production approval remain external prerequisites.

## Resumption

Preflight and targeted receipts are under `baseline/v2-original-completion/`. The unchanged SQL guard passed, Hardhat 3.18.0 and Python 3.14.4 loaded under Ubuntu WSL2, `pip check` passed and the four dependency audits exited zero. Both manifests independently verified 107/107. The approved heartbeat blobs remain `cb6fc611262dabfcd2787784e64f27172b7671bf` before amendment and `7609fa8518c4caa3ad89724e3e5a2557b84cacb7` at approval. The first registered protected preflight failed candidate binding due to a CRLF receipt. Its successor verified both manifests before the experimental-only frozen runtime comparison noticed the new journal edits. Both receipts are retained. AC was verified online and the active AC standby timer is disabled.

The bounded recovery and concurrency suite passed 121. The separate wall-clock run covered the scheduler fixture and 12 measured recovery attempts with four canonical confirmations and eight negative attempts. The focused correctness and SQL gate passed 442 with 88.53% V9 coverage. The timed diagnostic then ran the focused anchor probe and representative matched workload once under the original resource limits. The checkpoint stops at phase 5 readiness. Continue from the failed matched readiness gates and the open action and dispatch reconciliation rows. Preserve the original thresholds and register the final campaign only after readiness.
