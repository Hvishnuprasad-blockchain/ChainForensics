"""Validate the owner sweep and prepare the measured-results ADR insert."""

import argparse
import csv
import json
from dataclasses import asdict
from pathlib import Path

from scripts_v2 import v3_experiment as experiment
from scripts_v2 import v3_report, v3_sweep


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def expected_plan():
    args = v3_sweep.parser().parse_args([
        "--output", ".", "--first-seed", "1001", "--seed-count", "10", "--gas-price-gwei", "20",
    ])
    return {v3_sweep.receipt_name(config): config for config in v3_sweep.configurations(args)}


def validate(path, config, revision):
    run = read(path)
    if (run["schema_version"] != experiment.SCHEMA_VERSION or run["configuration"] != asdict(config)
            or run["source_commit"] != revision or run["run_id"] != path.stem or run["status"] != "complete"):
        raise ValueError(f"Incomplete or mismatched receipt: {path}")
    events = run["event_timings"]
    if ([event["position"] for event in events] != list(range(1, config.events + 1))
            or any(event["commit_ns"] is None for event in events)
            or run["metrics"]["committed_events"] != config.events):
        raise ValueError(f"Missing committed evidence: {path}")
    arrivals, faults = experiment.workload(config)
    if (run["arrival_schedule"] != [asdict(item) for item in arrivals]
            or run["integrity_fault_schedule"] != [asdict(item) for item in faults]
            or len(run["fault_results"]) != config.injected_faults):
        raise ValueError(f"Workload or fault evidence mismatch: {path}")
    if config.execution == "measured" and (run["gas_source"] != "local_chain_receipts"
            or any(tx["gas_used"] is None for tx in run["transactions"])):
        raise ValueError(f"Missing measured transaction receipts: {path}")
    return run


def import_simulations(sweep, shard, configs, revision):
    for path in sorted((shard / "runs").glob("*.json")):
        config = configs.get(path.stem)
        if config is None or config.execution != "simulation":
            raise ValueError(f"Shard contains a run outside the simulation plan: {path}")
        run = read(path)
        if run["status"] != "complete":
            continue
        validate(path, config, revision)
        destination = sweep / "runs" / path.name
        if destination.exists() and read(destination)["status"] == "complete":
            validate(destination, config, revision)
            continue
        v3_sweep.write_json(destination, run)


def write_adr_insert(output, revision):
    with (output / "statistics.csv").open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    lines = ["## Full measured sweep", "", f"Experimental source revision `{revision}`.", "",
             "| Workload | Strategy | Batch size | Interval (ms) | Metric | Seeds | Mean | 95% CI |",
             "| --- | --- | ---: | ---: | --- | ---: | ---: | --- |"]
    metrics = {"tamper_mean_ms", "tamper_p95_ms", "gas_per_event", "throughput_events_s"}
    for row in rows:
        if row["execution"] != "measured" or row["metric"] not in metrics:
            continue
        if row["n"] != "10":
            raise ValueError(f"Expected ten measured seeds for {row['strategy']} {row['metric']}")
        interval = f"[{float(row['ci_low']):.5g}, {float(row['ci_high']):.5g}]"
        values = [row[key] or "—" for key in ("workload", "strategy", "batch_size", "interval_ms", "metric", "n")]
        lines.append("| " + " | ".join([*values, f"{float(row['mean']):.5g}", interval]) + " |")
    (output / "adr-measured-results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sweep", type=Path)
    parser.add_argument("--hash-receipt", type=Path, default=Path("baseline/v3-hash/benchmark.json"))
    parser.add_argument("--output", type=Path, help="Use a directory separate from the sweep's own report")
    parser.add_argument("--import-simulation-shard", type=Path, action="append", default=[])
    args = parser.parse_args()
    sweep = args.sweep
    configs = expected_plan()
    plan = read(sweep / "plan.json")
    revision = plan["source_commit"]
    if plan["schema_version"] != experiment.SCHEMA_VERSION or plan["plan"] != {
        name: asdict(config) for name, config in configs.items()
    }:
        parser.error("The sweep plan differs from the required 660-run design")
    for shard in args.import_simulation_shard:
        import_simulations(sweep, shard, configs, revision)
    missing = [name for name in configs if not (sweep / "runs" / f"{name}.json").is_file()]
    if missing:
        if args.import_simulation_shard:
            print(f"Imported eligible simulation receipts. {len(missing)} configurations have no receipt yet.")
            return
        parser.error(f"{len(missing)} required receipts are missing")
    digests = {}
    for name, config in configs.items():
        run = validate(sweep / "runs" / f"{name}.json", config, revision)
        observed = [event["digest"] for event in run["event_timings"]]
        if digests.setdefault((config.seed, config.workload), observed) != observed:
            raise ValueError(f"Canonical evidence differs across strategies: {name}")
    output = args.output or sweep / "report-final"
    v3_report.generate(sweep, output, args.hash_receipt)
    write_adr_insert(output, revision)
    print(f"Validated {len(configs)} receipts and generated results in {output}")


if __name__ == "__main__":
    main()
