# V8 Slice 1 report

## Implementation and operation

The owner conditionally approved ThreatScore v1 and authorized Slice 1. `V2_THREAT_SCORE` uses the existing default-off switch. The protected gateway projects the synchronous V2 evidence journal into a dedicated `CF_V8_THREAT_DB` absolute `.sqlite3` path. Use a separate database for each deployment and trust domain. The SQLite projector persists the journal cursor, source observations and append-only score revisions atomically. It detects a missing or mismatched processed journal checkpoint before advancing. Replays and worker restarts reuse the persisted cursor. The journal and the existing V1 databases use their existing writers.

The operator-authenticated `GET /api/v2/incidents/{incident_id}/threat` returns the additive `threat_level`, evidence watermark, class and inputs, component contributions and evidence references. Use a path-safe incident reference or observation ID. For evidence without such an incident reference, the view also returns its deterministic V8 incident ID. Operators are authorized within the isolated gateway deployment. The response omits raw source identifiers and is non-cacheable. An incident ID without a V8 score returns `unscored` and `no_v8_evidence` without asserting the existence of a V1 row. An unavailable projector returns an evidence-unavailable response. With scoring off the route is absent. The protected V1 `risk_score`, `severity` and existing threat features and storage keep their established behavior.

Recurrence uses seven UTC days before the score subject's event time and excludes equal timestamps, duplicate incident IDs and underlying origin keys. It uses trusted journal flow IP observations and documented wallet actors on a specific chain and genesis. RPC IP recurrence is unavailable by default. `CF_V8_TRUST_RPC_JOURNAL=on` is an operator assertion about source provenance for the entire scoped journal. It is rejected with the fixture JSONL input configured. Configure a separate scoped journal when provenance differs, including across address-sharing boundaries. Gateway-redacted identities, replay dataset identities and wallet victim addresses are ineligible for source recurrence. Optional campaign context reuses the V7 registry, accepted observations, issuer allowlists and revocations. It requires the full four-stage sequence and evidence independent of the scored incident and its recurrence. A change to the pinned hashing, journal or correlation configuration requires a new projection and retention of the old state. Scope, device and network provenance remain deployment responsibilities.

## Formula and boundary analysis

`v8.threat.v1` computes **`0.30C + 0.50B + 0.15R + 0.05K`** with decimal arithmetic. Confidence is scaled to 0–100 and quantized to two decimal places half-even. Contributions retain their precision until the final half-even rounding to two places. The rounded score maps to Low `[0,30)`, Medium `[30,50)`, High `[50,75)` or Critical `[75,100]`. Optional contributions are zero when unavailable. Missing required inputs, unknown classes and informational `BENIGN` are unscored. The table has 30 entries covering nine established network identifiers including `BENIGN`, eight wallet identifiers, four RPC identifiers, seven gateway identifiers and two V7 campaign classifications. All 30 entries were exercised in the focused tests. Host tamper is gated. [Class table and normalization](V8_ARCHITECTURE_PROPOSAL.md)

Both `wallet_unexpected_operator_tx_possible_key_compromise` and `wallet_unauthorized_contract_success` use base 100. The first table uses no independently qualifying campaign. Each row applies to both identifiers.

| Confidence | First observation | One distinct prior | Two distinct priors | Three distinct priors | Four or more distinct priors |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0% | 50.00 High | 53.75 High | 57.50 High | 61.25 High | 65.00 High |
| 50% | 65.00 High | 68.75 High | 72.50 High | 76.25 Critical | 80.00 Critical |
| 75% | 72.50 High | 76.25 Critical | 80.00 Critical | 83.75 Critical | 87.50 Critical |
| 100% | 80.00 Critical | 83.75 Critical | 87.50 Critical | 91.25 Critical | 95.00 Critical |

At first occurrence, confidence `.8331` produces `74.99`, `.83315` normalizes half-even to `83.32` and produces `75.00`, and a full qualifying campaign contributes exactly five points. At 50% confidence, two priors leave the score High and a third moves it to Critical. The two producer paths currently emit confidence `1.0`. Under those producer semantics both indicators are Critical at first occurrence. Lower-confidence inputs still start at High. Keep the approved weights and boundaries. A minimum override is unnecessary on this evidence. Revisit if trusted operational data show downgraded confirmed privileged abuse or a producer changes its confidence semantics.

For sensitivity, a synthetic grid used each approved scored identifier, normalized confidence `0,25,50,75,100`, recurrence counts `0–4`, and absent or eligible campaign context. Campaign-class rows have a zero campaign bonus. The grid contains 1,400 cases. Baseline counts were **41 Low, 347 Medium, 770 High and 242 Critical**. For each individual weight change, the other three weights were rescaled proportionally to keep the total at 100%. Counts below show cases that moved down or up at least one level. The ±5 percentage-point grid is a sensitivity calculation over equally sampled inputs, with no production prevalence claim.

| Weight varied | −5 pp lower / higher | +5 pp lower / higher |
| --- | ---: | ---: |
| Confidence | 39 / 48 | 96 / 19 |
| Base severity | 111 / 9 | 28 / 40 |
| Recurrence | 58 / 55 | 90 / 21 |
| Campaign | 61 / 83 | 126 / 57 |

Missing campaign context reduces the score by at most 5.00 relative to otherwise identical eligible context. Each of the first four qualifying prior incidents adds 3.75. Later priors leave the numerical contribution capped at 15.00. Unknown identifiers and invalid confidence have no threat level. Focused tests cover the 30, 50 and 75 thresholds, exact ties, compatible aliases, and score extremes.

## Authorized database inspection

Read both SQLite files with read-only connections and query-only mode. Aggregate queries exported no raw records, identifiers, addresses, transaction hashes or payloads.

| Local database | Incident rows | Recorded creation dates | Class counts | Provenance findings |
| --- | ---: | --- | --- | --- |
| `chainforensics.db` | 246 | 2026-09-30 through 2026-12-29 | DDoS 202, DoS 26, BENIGN 5, PortScan 5, SQLInjection 5, BruteForce 3 | The simulator generator is consistent with 20 `cicids-*` records and the dashboard trigger generator with 21 `flow-live-*` records. V4 documents one additional synthetic equivalence incident. Of the other 204 rows, 202 DDoS records share one source, destination, creation day and exact feature payload. No collection log or provenance marker verified them or the remaining two records as genuine. |
| `test_chainforensics.db` | 12 | 2026-09-30 through 2026-10-08 | PortScan 12 | Test database with no independently verified collection provenance. All 12 have transaction references and lack explanation JSON. |

All 258 rows have class, confidence within `[0,1]`, a source IP field, a parseable event timestamp, a flow ID and an event hash. Flow IDs, event hashes and the combination of flow ID, timestamp, source IP and class were distinct within each file. There were no cross-file matches by event hash or the combined key. Replay variants can receive new identifiers. The 202 identical DDoS feature records require collection-side deduplication before statistical use. Neither schema records trusted actor provenance, a collection-mode attestation, campaign relationships or a V8 evidence watermark. Legacy threat level is null on 218 of 246 main rows and all 12 test rows. An on-chain reference demonstrates a ledger association under its own trust model. Synthetic inputs can also carry transaction references.

**Real-incident distribution analysis remains open.** No local cohort was verified as genuine. Qualification requires an authorized cohort with collection provenance or an explicit owner-approved amendment. [V4 fixture record](V4_GATE_REPORT.md)

## Host-tamper producer for owner review

Propose the deployment's designated host-integrity reviewer as the producer. That reviewer submits a typed `host_integrity_observation` v1 to the trusted evidence ingestion path after independent collection from an owner-authorized host. Require deployment scope, pseudonymous host and protected asset references, observed UTC time, collection run ID, baseline and observation evidence IDs, algorithm-tagged comparison digests, signed comparison verdict and the change-control decision reference. Prior immutable V2 evidence must bind the baseline to the host and asset, and the independent observation to that run and time. The review also verifies that the measured difference has no approved change in the authorized release record. Use an operator-managed issuer/key allowlist restricted by deployment scope and asset inventory, with effective and revocation times. Require the evidence and attestation to agree. A health signal, process crash or confirmed-head mismatch alone cannot supply this observation. Keep V8 host-tamper scoring unavailable until the owner names the issuer, collector, protected assets and trust boundary and approves this policy.

## Proposed initial Slice 2 admission and live predicates

Scope the initial recovery policy to the two RPC classes below. Both require a trusted, durable remediation record, current authorized enforcement state, the original scoped subject and destination, and a bounded read-only service-health probe. For each of the three approved verification slots, use a fresh trailing five-second interval wholly inside that slot and ending at the observation timestamp. Require continuous sensor coverage with monotonic sequence and time, no overflow, no dropped intervals, and an authenticated evidence digest bound to incident, action, trusted producer and slot. Reacquire only within the approved timeout, retry and slot rules. The existing V5 event signal and frozen V1 read-only lookup provide identity and provenance. They do not by themselves demonstrate live coverage or remediation.

| Recovery class | Trusted sensors and coverage | Proposed live pass and fail |
| --- | --- | --- |
| `rpc_port_probe` | Owner-enrolled instance of the V5 IPv4 SYN capture adapter with attested coverage counters across the affected protected ingress and ports 8545, 8546 and 30303. An authenticated read-only control-plane observation verifies the scoped mitigation. An independent operator health observer checks the expected legitimate service path. | Pass when the requested mitigation is active, the service health check succeeds and the fully covered interval records zero matching unapproved probe SYN observations at the protected interface. Fail on a conclusively observed matching probe or a conclusive absent/ineffective mitigation. |
| `rpc_repeated_auth_failure` | Owner-enrolled RPC ingress decision collector with authenticated sequence and UTC coverage for every configured entry path for the affected method and stable subject. Bind coverage to successful and failed decisions and to the immutable mitigation reference. An independent operator health observer checks a legitimate authorized read-only request. | Pass when the mitigation is active, the authorized request succeeds and the fully covered interval contains zero matching authentication-failure decisions and zero unapproved accepted decisions. Fail on a conclusively observed matching authentication failure, unapproved acceptance or conclusive absent/ineffective mitigation. |

Stale or incomplete sensor data, ambiguous identity, a missing positive control, timestamps outside the slot, or unavailable policy attestation produce an unresolved operational condition. A conclusive policy failure can be recorded as a fail when scope, evidence and timing are verified. Other classes remain unsupported for V8 recovery admission until approved separately. Neither a continuously covered sensor stream nor a configured producer identity has been qualified here. The owner must identify the enrolled producers, deployment scope and authoritative mitigation-read interface and approve the exact predicates before Slice 2.

## Qualification checkpoint

The final focused pytest selection passed **130 tests in 22.30 seconds**, exit `0`. It covered both V8 test files and the existing flags, hashing-rule, gateway, gateway SQL and V7 correlation suites. Coverage was **332/362 statements (91.71%)** across the two new production modules and added or replaced executable lines in the launcher and gateway modules. The first run exited `1` with 124 passes and one failure. The read-only access test used a token with both scopes. Its fixture now supplies a read-only token. An intermediate repeat passed all 127 tests before the journal-checkpoint and launcher cases were added. [Preserved Slice 1 receipts](../baseline/v8-slice1/)

The original and revised isolated baselines each passed 107 of 107 manifest checksums before implementation and again after tests. Both manifests and all 107 protected paths had an empty Git diff against `v2-V7-approved`. `git diff --check` passed. The owner accepted Slice 1 implementation commit `94cde0a24b392b8099fc868f5b8b93e106e791af`. V8 property, end-to-end local-chain, cumulative and hosted qualification remain pending their planned gates.
