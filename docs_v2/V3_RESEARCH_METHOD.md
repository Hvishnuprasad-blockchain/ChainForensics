# Sprint V3 research method

Each seed fixes a stream of unique event IDs, payload bytes, arrival offsets and random fault times and target positions. Steady gaps are uniform from 16 to 24 ms. Bursty gaps are 1 to 4 ms with an 80 to 105 ms pause every eight events. The same work items are used for every corresponding strategy and execution mode. The producer and writer share one dispatcher. Arrivals that occur while the dispatcher waits on the ledger stay in their original delivery order. Its scheduling and confirmation policy are part of the workload definition.

The primary window is `t_commit − t_event`, where `t_event` is the scheduled occurrence within the run. Measured runs realize that schedule against `perf_counter_ns` with a fresh time origin. Real scheduling can delay acceptance. Simulation uses a logical clock with fixed 4 ms transaction confirmation and zero modeled local CPU or I/O cost. Measurements use the first canonical receipt for one configured confirmation on a fresh local Hardhat deployment per run. Event-backed strategies use the event receipt. MerkleBatched uses its covering root receipt. Per-event timestamps distinguish occurrence, acceptance, WAL acknowledgement, flush and queue entry, event submission and confirmation, and commitment submission and confirmation. A recorded flush denotes the SQLite queue-staging instant. Its acknowledgement can follow it because the work is atomic. Throughput covers first occurrence to last successful commitment and counts all events in the final partial batch. Commit latency in the tables is acceptance to confirmation. The primary window includes dispatcher and ingestion delay.

Measured gas comes from local-chain receipts. Simulated gas uses the qualified V2 operation snapshot as a constant per operation and omits calldata variation, initial versus subsequent storage effects and network conditions. Both estimated cost columns multiply transaction gas by the explicit gas-price assumption, in gwei, and convert to ETH. Setup, funding and writer-grant transactions are outside the measured stream. The transaction table retains known mined receipts and submission attempts separately. Baseline data uses a distinct fixed 125 ms timer labeled “Simulation of an asynchronous batching pattern; not a vendor measurement.”

## Integrity-fault model

The experiment modifies only isolated synthetic verification replicas. The adversary can change a replica's evidence bytes or remove an evidence row, including pending rows. The writer database, its WAL, canonical input, writer credentials and trusted ledger are outside the adversary's write boundary. Operational SQLite tables share one file. The isolation in this experiment comes from physical database copies, with the trusted writer using the original. Each seeded injection has its own replica view and does not persist into other trials. The research tool creates its source and replicas in its own temporary directory and never accepts a target database.

Each fault has an offset sampled uniformly from first occurrence through 250 ms after the final scheduled occurrence, a randomly chosen target, and a preassigned alteration or deletion type. If the record has yet to be durably acknowledged at the injection time, that injection is ineligible. Otherwise the verifier checks immediately against the then-visible evidence prefix and trusted confirmation history. It checks the persistent fault again against the final evidence and trusted history by the observation deadline, defined as the later of the final scheduled injection and the end of the clean run. The experiment reconstructs those historical verification views from recorded times. It uses the existing read-only reconciler, local record validation, and Merkle reconstruction.

A detected fault yields a reconciliation violation at either observation. Baseline replicas reconcile cleanly. A modification changes the target's canonical bytes, and a deletion removes exactly one row. Undetected means that neither observation reported a violation. Report the fraction of eligible injections missed within each type and phase, plus the immediate missed fraction. An empty eligible set yields a missing rate and an explicit zero denominator. Classify eligibility and pre/post status separately from detection. A case can be before its Merkle commitment and already have its member event anchor, so retain that indicator. The scenario tests whether off-chain divergence from the trusted capture is detected. A ledger commits to the bytes submitted by its authorized writer. The study provides no evidence about source truth before that capture.

## Replication and reporting

Use independent seed-level runs as replicates for each matched configuration. Calculate event p95 by linear interpolation at zero-based rank `0.95 × (n − 1)`. A single event returns its value, and empty samples give missing metrics. Compute the arithmetic mean, sample standard deviation and two-sided 95% Student t interval across available seed-level values. A single seed has no interval. Rate intervals describe variability across seed-level eligible fractions and can cross the physical 0–1 bounds. Runs with no eligible faults for a rate are omitted from that rate's interval and retained with zero denominator. Results identify unsuccessful and missing runs, and retain each unsuccessful attempt separately. Smoke output uses one seed and yields no confidence intervals.

The frontier minimizes mean total estimated cost and mean event tamper window within matched execution mode, workload, event count, payload size, fault count, algorithm and gas price. A configuration is dominated when another has equal or better values for both objectives and strictly improves at least one. Exact ties are both non-dominated. CSV rows show the classification and number of seeds used. Simulated and measured frontiers remain distinct. The simulated gas model and receipt timings describe the specified workload, not network costs or finality on a public chain.

## Owner full sweep

Run this in Ubuntu WSL2 at the submitted source revision. The command uses the existing Python environment and the qualified local contract workspace. Change only `CF_V2_CONTRACT_WORKSPACE` if the same compiled workspace is stored elsewhere. The 20 gwei figure is an explicit cost scenario. Progress prints each configuration and its status. Repeat the same block at the same source revision to reuse completed receipts. Keep the output directory and use `v3_report` directly to regenerate figures after a sweep finishes.

```bash
cd '/mnt/d/project copy/ChainForensics' || exit $?
export CF_V2_PYTHON="$HOME/chainforensics-v1-baseline/.venv/bin/python"
export CF_V2_CONTRACT_WORKSPACE=/tmp/cf-v2-ledger.SsVvqu
out="$PWD/baseline/v3-full-run"
mkdir -p -- "$out" || exit $?
set -o pipefail
test "$(node --version)" = v22.22.1 || exit $?
npm_workspace="$(dirname -- "$(realpath -- "$CF_V2_CONTRACT_WORKSPACE/node_modules")")" || exit $?
node scripts_v2/zod_compat/apply.cjs "$npm_workspace" --check || exit $?
rc=0
"$CF_V2_PYTHON" -m scripts_v2.v3_sweep \
  --output "$out" --workspace "$CF_V2_CONTRACT_WORKSPACE" --execution both \
  --first-seed 1001 --seed-count 10 --events 120 --payload-bytes 512 --faults 24 \
  --batch-sizes 1 5 10 25 50 100 --flush-intervals-ms 10 50 250 --gas-price-gwei 20 \
  | tee -a "$out/sweep.log" || rc=$?
"$CF_V2_PYTHON" -m scripts_v2.v3_report --sweep "$out" \
  --hash-receipt baseline/v3-hash/benchmark.json --output "$out/report" || exit $?
printf 'Sweep exit %s. Receipts %s\n' "$rc" "$out"
exit "$rc"
```

The sweep writes `plan.json`, `sweep-status.json`, `runs/` and `failure-attempts/`. `report/` contains per-run, per-event, transaction and fault CSVs, seed-level statistics, Pareto membership and figures.

## Hash and anchor benchmarks

The off-chain study uses identical seeded raw bytes across algorithms at 128 B, 4 KiB, 64 KiB and 512 KiB. It times the provider's raw backend and V2 framed API separately. Canonical serialization has its own timing on a JSON record containing a same-size ASCII field. Each operation is warmed up 16 times. Seven samples use 1,500, 700, 120 or 18 operations per repetition respectively. Operation order is shuffled across repetitions. Report per-operation CPU time from `process_time_ns`, with sample spread. The provider uses the installed Python/OpenSSL backend for SHA-family algorithms and PyCryptodome for Keccak-256. CPU flags report available instructions. The study does not verify the runtime dispatch selected by a given backend.

The anchoring study deploys fresh instances of the approved V2 contract with matched initial role, pause and head state. It anchors eight identical synthetic record envelopes for each strategy, using four-record batches for root measurements. Record first versus subsequent writes, measured receipt gas, ABI calldata length, digest words, and fixed storage slots at deployment and after the stream. Calldata bytes can have different values at the same length. The compiler's two-word head layout allocates both fields for both digest widths. For a 256-bit digest the low word remains zero. Duplicate-map entries and per-root batch entries are additional storage outside the five fixed slots inspected.

The event-log-only cost is an analytical subtotal using 21,000 gas for the transaction, 68 nonzero calldata bytes at 16 gas each, and a one-topic 64-byte log at `375 + 375 + 8 × 64`. This model excludes memory expansion, execution, access checks, real calldata zeros, and replay or ordering controls. The receipt log would contain the digest, with zero words for it in application contract state. Historical retrieval and receipt proofs, duplicate checks, and head continuity would require separate infrastructure or a design with additional state. No ledger changes are part of the model. Network confirmation timings for this hypothetical design are unmeasured. Under the same per-event confirmation policy it would have no intentional batching window.

From the repository root, regenerate the tables and figures with the recorded inputs and no new measurements.

```bash
"$HOME/chainforensics-v1-baseline/.venv/bin/python" -m scripts_v2.v3_report \
  --sweep baseline/v3-full-run --hash-receipt baseline/v3-hash/benchmark.json \
  --output baseline/v3-full-run/report
```
