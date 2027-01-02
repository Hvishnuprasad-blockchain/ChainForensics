# V9 controlled functional release qualification

**PASS for the owner-authorized controlled functional release.** Candidate `ab55ea366aa6ec9864626e6ba63b9369646da3ed`, tree `ada255934968e1b68ae325416e2c8def444ab378`, has the strongest applicable evidence. The later SQLite snapshot correction at `0e4769c` passed 52 affected tests and retained controlled correctness in readiness, with remaining timing failures and no equivalent exact-candidate hosted qualification. The release selects the fully qualified runtime. The correction and its receipts remain in branch history.

| Release gate | Verified result |
| --- | --- |
| Firewall and active prevention | Managed and signed authorized submissions passed. Denied, malformed, unsupported and unauthorized requests were blocked or held as required. |
| Controlled actions | Guardian pause, ERC-20 and NFT revocation, timed target blocking, restart recovery and dispatch reconciliation passed. Signed approval, replay protection and gateway controls remain in scope. |
| Durable evidence | With the identical runtime, 3,360 of 3,360 expected decisions committed and 1,120 anchors finalized in the registered matched workload. The measured enforce arm separately linked 224 durable decisions and dispatch outcomes to 224 canonical transactions and blocked its independent denial without a state change. |
| Focused and cumulative regression | 450 focused passes at 88.39% V9 coverage, with one timing test deselected. Original and corrected cumulative lanes passed by input equivalence at 431 and 435 V2 passes and 87.34% and 87.32% coverage, with two skips each. |
| Security and dependency checks | Exact-candidate hosted security passed. All four local dependency audits apply to identical inputs, and the npm audit reported zero findings. |
| Protected integrity | Each 107-file manifest verified before and after its cumulative lane. Protected inputs match the approved baseline and the authorized heartbeat blob remains pinned. |
| Exact-candidate hosted qualification | All seven checks passed on draft PR #10. All four workflow runs name `ab55ea3`, and the hosted merge tree equals the candidate tree. |

[Focused receipt](../baseline/v2-original-completion/qualification-ab55ea3/focused/raw.log) · [Cumulative input comparison](../baseline/v2-original-completion/qualification-ab55ea3/cumulative-input-equivalence.txt) · [Cumulative receipts](../baseline/v2-original-completion/qualification-ca8e528/cumulative/validated-results.json) · [Durability](../baseline/v2-original-completion/registered-6215550/matched-1/evaluated-results.json) · [Enforce audit](../baseline/v2-original-completion/enforce-matched-readiness/diagnostic-absolute/enforce.audit.json) · [Hosted identity](../baseline/v2-original-completion/qualification-ab55ea3/hosted-runs-verified.json)

The original matrix remains at **12 of 17 groups closed**. Original monitor, enforce and anchoring latency limits remain unmet. Full concurrency-1 qualification remains incomplete and concurrency-8 remains pending. The historical unattributed decision gap stays in the record. Genuine V8 validation still requires a provenance-qualified incident cohort and independent ground truth. Production readiness remains unestablished and production execution remains disabled. [Original matrix and stabilization backlog](V2_ORIGINAL_COMPLETION.md)
