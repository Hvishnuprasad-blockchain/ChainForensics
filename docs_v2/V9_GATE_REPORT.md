# V9 controlled experimental qualification gate

## Owner amendment and candidate

The owner explicitly amended the January 10, 2027 milestone to include controlled experimental V9 and conditionally accepted Slice 5 focused evidence. Frozen implementation is `7161e50972baba8782f5753d200cbecba07d4cdd`. Controlled qualification is `253fa1df4f984ea7f6a66ef8ee332f2b34d2c3b9`, report `a5dd0212d222dbc14e7482d6023c58d0c0f373fc`, and diagnostics `3d8ffc3b7f43f0b1d01664c4fa4108ece763c616`. The runtime, contracts, and V9 test sources are identical across those checkpoints. Exact hosted qualification for the amended candidate remains open.

**EXCEPTED — FAILED — OWNER EXCEPTION ACCEPTED FOR CONTROLLED EXPERIMENTAL MILESTONE ONLY.** The original focused additional proxy p95 threshold is 15 ms. The full suite and repeats 2 and 4 measured 21.369, 21.491 and 19.569 ms. All controlled p99 results met 40 ms. Python recorded 317 passes and one failure in 54.57 s. All 21 contract cases passed. Core coverage was 424/473 statements (89.64%). Finality p95 and maximum were 3.125 s. Preserve all receipts. Any new retained matched-load failure needs its own disposition. [Slice 5 evidence](V9_SLICE_5_REPORT.md)

## Evidence map and remaining gates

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

No final experimental campaign is registered. Open items are outstanding retained gates, with no result credited before execution.

