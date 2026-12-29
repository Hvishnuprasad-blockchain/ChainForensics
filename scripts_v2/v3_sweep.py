"""Run or resume Sprint V3 experiments, retaining one receipt per configuration and seed."""

import argparse
import json
import math
import os
import subprocess
from contextlib import nullcontext
from dataclasses import asdict
from pathlib import Path
from time import time_ns

from scripts_v2 import v3_experiment as experiment

DEFAULT_SIZES = (1, 5, 10, 25, 50, 100)
DEFAULT_INTERVALS = (10, 50, 250)


def configurations(args):
    policies = [("synchronous", None, None)]
    policies.extend(("time_batched", None, interval) for interval in args.flush_intervals_ms)
    policies.extend((name, size, None) for name in ("size_batched", "merkle_batched") for size in args.batch_sizes)
    schemes = ("simulation", "measured") if args.execution == "both" else (args.execution,)
    for seed in range(args.first_seed, args.first_seed + args.seed_count):
        for pattern in ("steady", "bursty"):
            for execution in schemes:
                current = policies + ([("async_baseline", None, 125)] if execution == "simulation" else [])
                for strategy, size, interval in current:
                    yield experiment.Configuration(seed, pattern, args.events, args.payload_bytes, args.faults,
                                                   strategy, execution, args.gas_price_gwei, size, interval)


def receipt_name(config: experiment.Configuration) -> str:
    suffix = ""
    if config.batch_size is not None:
        suffix = f"-n{config.batch_size}"
    elif config.interval_ms is not None:
        suffix = f"-ms{config.interval_ms}"
    return f"{config.execution}-{config.workload}-{config.strategy}{suffix}-s{config.seed}"


def write_json(path: Path, value) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def source_commit() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", required=True, type=Path)
    cli.add_argument("--execution", choices=("both", "simulation", "measured"), default="both")
    cli.add_argument("--workspace", type=Path)
    cli.add_argument("--seed-count", type=int, required=True)
    cli.add_argument("--first-seed", type=int, default=1)
    cli.add_argument("--events", type=int, default=120)
    cli.add_argument("--payload-bytes", type=int, default=512)
    cli.add_argument("--faults", type=int, default=24)
    cli.add_argument("--batch-sizes", nargs="+", type=int, default=DEFAULT_SIZES)
    cli.add_argument("--flush-intervals-ms", nargs="+", type=int, default=DEFAULT_INTERVALS)
    cli.add_argument("--gas-price-gwei", required=True, type=float)
    return cli


def main(argv=None) -> int:
    cli = parser()
    args = cli.parse_args(argv)
    if args.seed_count < 1 or args.events < 1 or not 1 <= args.payload_bytes <= 900_000 or args.faults < 0:
        cli.error("Expected positive seed/event counts and payload size, and a nonnegative fault count")
    if any(item < 1 for item in (*args.batch_sizes, *args.flush_intervals_ms)):
        cli.error("Batch sizes and flush intervals must be positive")
    if len(set(args.batch_sizes)) != len(args.batch_sizes) or len(set(args.flush_intervals_ms)) != len(args.flush_intervals_ms):
        cli.error("Batch sizes and flush intervals must be distinct")
    if args.execution != "simulation" and args.workspace is None:
        cli.error("Pass the qualified contract workspace for measured runs")
    if not math.isfinite(args.gas_price_gwei) or args.gas_price_gwei < 0:
        cli.error("Gas price must be finite and nonnegative")

    revision = source_commit()
    output = args.output.resolve()
    runs = output / "runs"
    failed_dir = output / "failure-attempts"
    runs.mkdir(parents=True, exist_ok=True)
    failed_dir.mkdir(exist_ok=True)
    configs = tuple(configurations(args))
    environment = experiment.environment()
    if args.execution != "simulation":
        environment.update(node="22.22.1", hardhat="3.18.0")
    manifest = {"schema_version": experiment.SCHEMA_VERSION, "source_commit": revision,
                "plan": {receipt_name(config): asdict(config) for config in configs}}
    manifest_path = output / "plan.json"
    if manifest_path.exists() and json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        cli.error("Receipt directory belongs to a different sweep or source commit")
    write_json(manifest_path, manifest)
    counts = dict(complete=0, incomplete=0, reused=0, total=len(configs))
    pending = []
    for config in configs:
        path = runs / f"{receipt_name(config)}.json"
        if path.exists():
            stored = json.loads(path.read_text(encoding="utf-8"))
            if stored["status"] == "complete" and stored["configuration"] == asdict(config) and stored["source_commit"] == revision:
                counts["complete"] += 1
                counts["reused"] += 1
                continue
        pending.append((config, path))
    print(f"Receipts {output}. Reusing {counts['reused']} of {len(configs)} runs.", flush=True)
    needs_node = any(config.execution == "measured" for config, _ in pending)
    context = experiment.loopback(args.workspace) if needs_node else nullcontext(None)
    try:
        with context as isolated:
            for index, (config, path) in enumerate(pending, counts["reused"] + 1):
                try:
                    result = experiment.run(config, isolated if config.execution == "measured" else None)
                except Exception as exc:
                    result = {"schema_version": experiment.SCHEMA_VERSION, "configuration": asdict(config),
                              "status": "incomplete", "error": f"{type(exc).__name__}: {exc}"}
                result.update(source_commit=revision, environment=environment, run_id=path.stem)
                if result["status"] == "complete":
                    counts["complete"] += 1
                else:
                    counts["incomplete"] += 1
                    write_json(failed_dir / f"{path.stem}-{time_ns()}.json", result)
                write_json(path, result)
                print(f"[{index}/{len(configs)}] {path.stem} {result['status']}", flush=True)
    finally:
        write_json(output / "sweep-status.json", counts)
    return int(counts["complete"] != counts["total"])


if __name__ == "__main__":
    raise SystemExit(main())
