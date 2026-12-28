# ADR V2-004 — SHA-512 policy and logging strategy

Status. SHA-512 remains the default. Recommendations are provisional pending the owner-run sweep and Sprint V3 approval.

## Policy and hash measurements

Keep the approved SHA-512 primary, framing and algorithm ID. Use the approved V2 Python verifier and obtain commitments through the configured confirmation policy. The EVM stores the digest and SHA-512 verification runs off-chain. The benchmark applied no acceptance threshold. The owner has supplied no workload budget for an algorithm decision.

The WSL2 run used an AMD Ryzen 5 7235HS with `sha_ni` visible, Python 3.14.4, OpenSSL 3.5.5 and PyCryptodome 3.24.1. CPU feature visibility establishes instruction availability. The run did not trace backend dispatch. Raw median time in µs per operation follows. Each value comes from seven samples of repeated operations. The receipt retains sample values, standard deviations, iteration counts, canonical serialization and framed hashing timings.

| Algorithm | 128 B | 4 KiB | 64 KiB | 512 KiB |
| --- | ---: | ---: | ---: | ---: |
| SHA-512 | 1.804 | 9.439 | 125.155 | 1048.355 |
| SHA-256 | 1.352 | 4.875 | 60.213 | 454.445 |
| SHA3-256 | 1.786 | 16.566 | 244.000 | 1976.275 |
| Keccak-256 | 7.649 | 25.773 | 285.267 | 2215.990 |
| SHA-512/256 | 1.802 | 9.581 | 128.781 | 1056.739 |

For 4 KiB, framed SHA-512 took 13.16 µs median with 0.73 µs sample standard deviation. Framed dual hashing took 24.16 µs median with 1.26 µs sample standard deviation. Canonical serialization of the 4 KiB record field had a median of 30.20 µs. These numbers describe one CPU and runtime configuration. [Raw samples and environment](../baseline/v3-hash/benchmark.json) · [Hash cost CSV](../baseline/v3-hash/report/hash-cost.csv).

## Receipt gas and contract storage

Compare the same ordered evidence on deployments with matching roles, pause state and starting heads. The first and second writes capture the initial and subsequent head transitions. SHA-512 fills two logical digest words, and SHA-256 fills one. The ABI submits both word positions for either algorithm. Event calldata was 196 bytes and root calldata was 228 bytes in each width. The observed fixed slots showed a zero low word for SHA-256 and a populated low word for SHA-512. The packed counters occupied the same slot. The application also stores duplicate entries and batch metadata. Per-receipt gas reflects calldata byte values, prior storage values and the complete contract operation. [Receipt gas CSV](../baseline/v3-hash/report/anchor-cost.csv) · [Fixed slot observations](../baseline/v3-hash/report/anchor-storage.csv).

| Ledger operation | SHA-512 first | SHA-256 first | SHA-512 second | SHA-256 second |
| --- | ---: | ---: | ---: | ---: |
| `anchorEvent` | 123,523 | 103,268 | 73,071 | 69,561 |
| `anchorBatchRoot` | 110,168 | 89,913 | 76,816 | 73,306 |

## Mitigation comparison

The time and gas observations are for eight steady events in one local run of each configuration, with four events per Merkle batch. The cost figures are estimated from those receipts and the 20 gwei scenario. Confirmation uses one local canonical receipt. Gas excludes deployment and funding. Run ordering and OS scheduling affect measured windows.

| Approach | Transactions | Total gas | Gas/event | Mean window | Estimated ETH |
| --- | ---: | ---: | ---: | ---: | ---: |
| Per-event SHA-512 | 8 | 635,020 | 79,377.5 | 333.12 ms | 0.0127004 |
| Merkle-batched SHA-512 | 10 | 822,004 | 102,750.5 | 671.11 ms | 0.01644008 |
| Dual hash with SHA-512 primary | 8 | 634,948 | 79,368.5 | 224.95 ms | 0.01269896 |
| Digest in an event log only, analytical subtotal | 8 | 186,800 | 23,350 | Unmeasured | 0.003736 |

Per-event anchors give the earliest strategy confirmation without an intentional flush delay. The Merkle option supports position-bound inclusion proofs and needs all eight approved member anchors before the two roots. Dual hashing adds a local SHA-256 digest and corresponding validation. The approved ledger still stores the SHA-512 primary. The small receipt-gas difference between dual and single hashing reflects different calldata and storage values. The timing result for dual hashing is one run and gives no evidence of a latency advantage. An event-log-only design would need historical receipt retrieval and independent controls for duplicate detection and ordered heads. Its analytical subtotal excludes execution, permissions and continuity controls. [Mitigation records](../baseline/v3-hash/report/mitigation.csv) · [Cost and timing assumptions](V3_RESEARCH_METHOD.md#hash-and-anchor-benchmarks).

## Theoretical digest margin source status

The table separates digest width from security estimates. These estimates depend on the attack model and its assumptions. The sprint has no owner-supplied or verified sources for the requested estimates. The table records that gap and makes no system-wide quantum security claim.

| Digest | Width | Classical preimage | Classical collision | Theoretical quantum preimage | Theoretical quantum collision |
| --- | ---: | --- | --- | --- | --- |
| SHA-512 | 512 bits | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY |
| SHA-256 | 256 bits | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY |
| SHA3-256 | 256 bits | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY |
| Keccak-256 | 256 bits | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY |
| SHA-512/256 | 256 bits | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY | TODO-VERIFY |

## Anchoring by record class

- **Incident-critical evidence — Synchronous.** Confirm each record as soon as the writer and configured chain policy allow. In the measured smoke, the mean window was 319.66 ms for steady and 306.04 ms for bursty input, with 79,371.5 gas per event.
- **High-volume decision logs — MerkleBatched where ordered inclusion proofs are required.** The approved ledger provides root proofs at added cost and delay. With size five, the measured smoke averaged 509.14 ms for steady and 459.35 ms for bursty input at 102,744.5 gas per event. Synchronous used fewer transactions and had a shorter mean window for both smoke workloads. The smoke therefore conflicts with a cost or latency justification for choosing MerkleBatched. It supports evaluating the proof trade-off in the full sweep. [Smoke receipt](../baseline/v3-smoke/summary.md).

Retain SHA-512 and record the full sweep before accepting either a changing cost target or a system-wide performance conclusion. If results breach an owner-defined budget, stop at an explicit policy decision.
