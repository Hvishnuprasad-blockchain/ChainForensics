"""Benchmark qualified hashing and anchor widths on a disposable V2 ledger."""

import argparse
import json
import random
from pathlib import Path
from statistics import mean, median, stdev
from time import process_time_ns

from cf_v2.canonical import canonical_bytes
from cf_v2.flags import HashAlgorithm
from cf_v2.hash_provider import HashProvider, PayloadType, UnsupportedAlgorithm, digest_size
from scripts_v2 import v3_experiment as experiment
from scripts_v2.v3_sweep import source_commit, write_json

PAYLOAD_ITERATIONS = {128: 1500, 4096: 700, 65536: 120, 524288: 18}
SEED = 173
WARM_UP = 16
REPETITIONS = 7
GAS_PRICE_GWEI = 20.0


def benchmark_hash():
    providers = {}
    support = {}
    for algorithm in HashAlgorithm:
        try:
            provider = HashProvider(algorithm)
            provider.digest(b"", PayloadType.EVIDENCE)
        except UnsupportedAlgorithm as exc:
            support[algorithm.value] = str(exc)
        else:
            providers[algorithm.value] = provider
            support[algorithm.value] = "available"

    data = random.Random(SEED)
    rows = []
    for size, iterations in PAYLOAD_ITERATIONS.items():
        payload = data.randbytes(size)
        document = {"event_id": "synthetic-hash-cost", "content": payload.hex()[:size]}
        workloads = {("canonical_serialization", ""): lambda: canonical_bytes(document)}
        for name, provider in providers.items():
            workloads["raw_hash", name] = lambda p=provider: p._raw_digest(payload, p.algorithm)
            workloads["framed_hash", name] = lambda p=provider: p.digest(payload, PayloadType.EVIDENCE)
        dual = HashProvider(dual_hash=True)
        workloads["framed_dual_hash", "sha512+sha256"] = lambda: dual.digest_pair(payload, PayloadType.EVIDENCE)
        samples = {key: [] for key in workloads}
        for operation in workloads.values():
            for _ in range(WARM_UP):
                operation()
        order = list(workloads)
        for _ in range(REPETITIONS):
            data.shuffle(order)
            for key in order:
                operation = workloads[key]
                start = process_time_ns()
                for _ in range(iterations):
                    operation()
                samples[key].append((process_time_ns() - start) / iterations)
        for (mode, algorithm), times in samples.items():
            rows.append({"mode": mode, "algorithm": algorithm, "raw_input_bytes": size,
                         "bytes_processed": len(canonical_bytes(document)) if mode == "canonical_serialization" else size,
                         "iterations_per_repetition": iterations, "warm_up_iterations": WARM_UP,
                         "repetitions": REPETITIONS, "sample_ns_per_operation": times,
                         "mean_ns": mean(times), "median_ns": median(times), "sd_ns": stdev(times),
                         "min_ns": min(times), "max_ns": max(times)})
    return rows, support


def benchmark_anchors(local):
    traces = {}
    axes = [("per_event_sha512", "sha512", "synchronous", None, False),
            ("per_event_sha256", "sha256", "synchronous", None, False),
            ("merkle_sha512", "sha512", "merkle_batched", 4, False),
            ("merkle_sha256", "sha256", "merkle_batched", 4, False),
            ("dual_hash", "sha512", "synchronous", None, True)]
    for name, algorithm, strategy, batch_size, dual in axes:
        config = experiment.Configuration(SEED, "steady", 8, 512, 0, strategy, "measured", GAS_PRICE_GWEI,
                                          batch_size=batch_size, algorithm=algorithm, dual_hash=dual)
        result = experiment.run(config, local, observe_storage=True)
        if result["status"] != "complete":
            raise RuntimeError(result["error"])
        traces[name] = result
        print(f"{name}: {result['metrics']['transaction_count']} receipts", flush=True)

    anchors = []
    for name, trace in traces.items():
        for kind in ("event", "batch"):
            transactions = [row for row in trace["transactions"] if row["kind"] == kind]
            for index, tx in enumerate(transactions):
                anchors.append({"configuration": name, "algorithm": trace["configuration"]["algorithm"],
                                "operation": kind, "ordinal": index + 1,
                                "head_transition": "initial" if index == 0 else "subsequent",
                                "logical_digest_words": tx["digest_words"], "gas_used": tx["gas_used"],
                                "calldata_bytes": tx["calldata_bytes"], "receipt_hash": tx["transaction_hash"],
                                "measurement": "actual local V2 receipt"})
    return traces, anchors


def compare_mitigations(traces):
    notes = {
        "per_event_sha512": ("Two-word head and one duplicate-map entry per event",
                             "Confirm each event and reconcile the ordered chain",
                             "One transaction for each evidence record", "Evidence provenance depends on capture"),
        "merkle_sha512": ("Two-word event/batch heads, event duplicate entries and one batch entry per root",
                          "Check contiguous event anchors and verify the inclusion proof against the confirmed root",
                          "Adds a root transaction per batch and fills batches before submission",
                          "Root confirmation comes after event confirmation"),
        "dual_hash": ("Same on-chain layout as per-event SHA-512, plus a local secondary digest per record",
                      "Recompute both local digests and check the primary against the ledger",
                      "Adds off-chain SHA-256 computation with the same count of primary anchors",
                      "The secondary digest has no independent V2 chain anchor"),
    }
    approaches = []
    for name, (storage, verification, operational, limitation) in notes.items():
        measured = traces[name]["metrics"]
        approaches.append({"approach": name, "gas_source": "actual local V2 receipts", "storage": storage,
                           "verification": verification, "operational_tradeoff": operational, "security_limit": limitation,
                           "transaction_count": measured["transaction_count"], "total_gas": measured["total_gas"],
                           "gas_per_event": measured["gas_per_event"], "tamper_mean_ms": measured["tamper_mean_ms"],
                           "tamper_p95_ms": measured["tamper_p95_ms"],
                           "estimated_cost_eth": measured["estimated_cost_eth"]})

    # Model only the named cost components for a single 64-byte record log.
    gas_per_event = 21000 + (4 + 64) * 16 + 375 + 375 + 64 * 8
    count = traces["per_event_sha512"]["configuration"]["events"]
    approaches.append({"approach": "event_log_only_sha512", "gas_source": "analytical component subtotal",
                       "storage": "64 digest bytes in a one-topic log, zero digest words in contract state",
                       "verification": "Retain or retrieve historical receipts and verify inclusion and log ordering",
                       "operational_tradeoff": "Model covers transaction intrinsic gas and a one-topic log with 64 data bytes",
                       "security_limit": "A log-only design needs separate controls for duplicate checks and head continuity",
                       "transaction_count": count, "total_gas": count * gas_per_event, "gas_per_event": gas_per_event,
                       "tamper_mean_ms": None, "tamper_p95_ms": None,
                       "estimated_cost_eth": count * gas_per_event * GAS_PRICE_GWEI / 1_000_000_000})
    return approaches


def margin_status(support):
    return [{"algorithm": kind.value, "digest_bits": 8 * digest_size(kind), "runtime": support[kind.value],
             "classical_preimage": "TODO-VERIFY", "classical_collision": "TODO-VERIFY",
             "theoretical_quantum_preimage": "TODO-VERIFY", "theoretical_quantum_collision": "TODO-VERIFY",
             "source_status": "No supplied or verified source for hardness estimates"} for kind in HashAlgorithm]


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--workspace", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    hashing, support = benchmark_hash()
    with experiment.loopback(args.workspace) as local:
        traces, anchors = benchmark_anchors(local)
    sample = {"schema_version": experiment.SCHEMA_VERSION, "source_commit": source_commit(),
              "environment": experiment.environment() | {"node": "22.22.1", "hardhat": "3.18.0"},
              "configuration": {"seed": SEED, "repetitions": REPETITIONS, "warm_up": WARM_UP,
                                "clock": "process_time_ns", "gas_price_gwei": GAS_PRICE_GWEI},
              "hash_rows": hashing, "algorithm_support": support, "anchors": anchors, "anchor_traces": traces,
              "mitigations": compare_mitigations(traces), "margin_source_status": margin_status(support)}
    write_json(args.output, sample)
    print(f"Hash and anchoring receipts: {args.output}", flush=True)


if __name__ == "__main__":
    main()
