# ADR V2-004 — SHA-512 policy and logging strategy

Status. SHA-512 is the default. The owner-run sweep is complete. The record-class recommendations await Sprint V3 approval.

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

## Full-sweep results

The owner sweep completed 320 measured runs and 340 simulations across ten independent seeds and both workloads. Each run offered 120 records. The table shows seed-level means with two-sided 95% confidence intervals. The p95 and maximum columns average the corresponding within-run statistics. Gas and cost use the actual local receipts and the 20 gwei scenario. [All configurations and intervals](../baseline/v3-full-run/report-final/statistics.csv) · [Per-run metrics](../baseline/v3-full-run/report-final/runs.csv) · [Measured ADR tables](../baseline/v3-full-run/report-final/adr-measured-results.md).

| Workload | Strategy | Mean window (ms) | p95 window (ms) | Max window (ms) | Gas per event | Transactions | Cost per run (ETH) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Steady | Synchronous | 3,060 [2,648, 3,473] | 5,588 [4,957, 6,218] | 5,854 [5,210, 6,497] | 73,485 | 120 | 0.17636 |
| Steady | MerkleBatched, size 5 | 3,798 [3,667, 3,929] | 6,809 [6,527, 7,091] | 7,105 [6,817, 7,392] | 89,125 | 144 | 0.21390 |
| Bursty | Synchronous | 3,350 [3,031, 3,668] | 6,190 [5,630, 6,750] | 6,567 [5,995, 7,140] | 73,485 | 120 | 0.17636 |
| Bursty | MerkleBatched, size 5 | 4,206 [3,880, 4,532] | 7,541 [7,073, 8,009] | 7,823 [7,353, 8,293] | 89,125 | 144 | 0.21390 |

At size five MerkleBatched raised mean window by about 24% for steady and 26% for bursty input and gas per event by about 21%. Mean acceptance-to-commit latency rose from 59.63 to 377.55 ms in steady and from 58.78 to 376.80 ms in bursty input. Throughput changed from 14.72 to 12.78 events/s in steady and from 14.91 to 12.88 events/s in bursty input. The offered arrivals could queue faster than a single writer confirmed them, so the tamper window includes substantial intake delay. At size 100 the two covering roots reduced the overhead to 122 transactions and 75,043 gas/event, while the mean window reached 7,117 ms steady and 7,558 ms bursty. The highest recorded measured window was 14,989 ms in a bursty MerkleBatched size-one run. On the measured mean-cost/mean-window frontier the 50 ms TimeBatched setting led steady input and the 10 ms setting led bursty input. The frontier describes these measured means. [Pareto data](../baseline/v3-full-run/report-final/pareto.csv) · [Frontier figure](../baseline/v3-full-run/report-final/figures/cost-window-pareto.svg).

Measured runs recorded zero undetected modifications out of 803 eligible injections and zero undetected deletions out of 762. Simulation recorded zero out of 2,299 and zero out of 2,039 respectively. The measured injection set excluded 6,115 ineligible attempts and the simulation excluded 3,822. Eligible injections exercise the isolated replica threat model and the recorded observation deadlines. An observed zero rate with a zero-width seed-level interval describes these trials and their eligible observations. It supplies no bound on undetected alterations outside the trial design. [Fault results](../baseline/v3-full-run/report-final/faults.csv) · [Research method](V3_RESEARCH_METHOD.md).

## Anchoring by record class

- **Incident-critical evidence — Synchronous.** Confirm each record as soon as the writer and chain policy allow. The measured acceptance-to-commit latency and transaction count support this policy for the tested stream.
- **High-volume decision logs — MerkleBatched where ordered inclusion proofs are required.** Choose the batch size using the measured window and gas together. The results show a cost and latency premium for the approved ledger’s batch proofs. TimeBatched and SizeBatched used one event transaction each in the tested stream, and the measured Pareto frontier favored TimeBatched when cost and window were the objectives.

Keep SHA-512 under the approved policy. If future results breach an owner-defined budget, stop at an explicit policy decision.
