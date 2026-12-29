"""Regenerate Sprint V3 tables, confidence intervals and SVG figures from receipts."""

import argparse
import csv
import json
from collections import defaultdict
from html import escape
from math import sqrt
from pathlib import Path
from statistics import mean, stdev

from scipy.stats import t

from scripts_v2.v3_experiment import SCHEMA_VERSION

GROUP_KEYS = ("execution", "workload", "strategy", "batch_size", "interval_ms", "events", "payload_bytes",
              "injected_faults", "algorithm", "dual_hash", "gas_price_gwei")
PLOT_METRICS = {
    "tamper_mean_ms": "Mean tamper window (ms)",
    "tamper_p95_ms": "95th percentile tamper window (ms)",
    "gas_per_event": "Gas per committed event",
    "transaction_count": "Mined stream transactions",
    "commit_latency_ms": "Mean commit latency (ms)",
    "throughput_events_s": "Throughput (events/s)",
    "undetected_modification_rate": "Undetected modification fraction",
    "undetected_deletion_rate": "Undetected deletion fraction",
    "estimated_cost_eth": "Estimated stream cost (ETH)",
}
COLORS = {"synchronous": "#245c85", "time_batched": "#006d51", "size_batched": "#935909",
          "merkle_batched": "#803879", "async_baseline": "#4e5761"}


def confidence(values):
    eligible = [value for value in values if value is not None]
    count = len(eligible)
    if count == 0:
        return {"n": 0, "mean": None, "sd": None, "ci_low": None, "ci_high": None}
    center = mean(eligible)
    if count == 1:
        return {"n": 1, "mean": center, "sd": None, "ci_low": None, "ci_high": None}
    deviation = stdev(eligible)
    radius = float(t.ppf(0.975, count - 1)) * deviation / sqrt(count)
    return {"n": count, "mean": center, "sd": deviation, "ci_low": center - radius, "ci_high": center + radius}


def collect(runs):
    configurations = defaultdict(list)
    for run in runs:
        group = tuple(run["configuration"][key] for key in GROUP_KEYS)
        configurations[group].append(run)
    for group, observations in configurations.items():
        metrics = set().union(*(item.get("metrics", {}) for item in observations), PLOT_METRICS.keys())
        complete = [item for item in observations if item["status"] == "complete"]
        seeds = [item["configuration"]["seed"] for item in complete]
        if len(set(seeds)) != len(seeds):
            raise ValueError("A configuration contains duplicate successful seed receipts")
        for metric in sorted(metrics):
            stats = confidence([item["metrics"].get(metric) for item in complete])
            yield dict(zip(GROUP_KEYS, group, strict=True)) | {
                "metric": metric, "runs_recorded": len(observations), "runs_complete": len(complete),
                "runs_incomplete": len(observations) - len(complete),
            } | stats


def pareto(points):
    """Minimize mean run cost and mean event window within one matched facet."""
    return [row | {"dominated": any(
        other["cost_eth"] <= row["cost_eth"] and other["mean_window_ms"] <= row["mean_window_ms"]
        and (other["cost_eth"] < row["cost_eth"] or other["mean_window_ms"] < row["mean_window_ms"])
        for other in points
    )} for row in points]


def frontiers(stats):
    paired = defaultdict(dict)
    for row in stats:
        if row["mean"] is not None:
            key = tuple(row[k] for k in GROUP_KEYS)
            paired[key][row["metric"]] = row
    facets = defaultdict(list)
    for key, items in paired.items():
        if "estimated_cost_eth" in items and "tamper_mean_ms" in items:
            group = dict(zip(GROUP_KEYS, key, strict=True))
            facet = tuple(group[k] for k in GROUP_KEYS if k not in {"strategy", "batch_size", "interval_ms"})
            facets[facet].append(group | {"cost_eth": items["estimated_cost_eth"]["mean"],
                                         "mean_window_ms": items["tamper_mean_ms"]["mean"],
                                         "seeds": items["tamper_mean_ms"]["n"]})
    return [row for group in facets.values() for row in pareto(group)]


def write_csv(path: Path, rows, columns=()):
    rows = list(rows)
    keys = list(dict.fromkeys([*columns, *(key for row in rows for key in row)]))
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, keys)
        writer.writeheader()
        writer.writerows({key: json.dumps(value) if isinstance(value, (list, dict)) else value
                          for key, value in row.items()} for row in rows)


def label(row):
    names = {"synchronous": "Synchronous", "time_batched": "TimeBatched", "size_batched": "SizeBatched",
             "merkle_batched": "MerkleBatched", "async_baseline": "Async simulation"}
    name = names[row["strategy"]]
    if row["batch_size"] is not None:
        return f"{name} · n={row['batch_size']}"
    if row["interval_ms"] is not None:
        return f"{name} · {row['interval_ms']} ms"
    return name


def svg_text(x, y, text, size=13, anchor="start", bold=False):
    weight = ' font-weight="600"' if bold else ""
    return f'<text x="{x}" y="{y}" font-size="{size}" text-anchor="{anchor}"{weight}>{escape(str(text))}</text>'


def svg_line(x0, y0, x1, y1, stroke="#d8e0e7", width=1):
    return f'<line x1="{x0:.2f}" y1="{y0:.2f}" x2="{x1:.2f}" y2="{y1:.2f}" stroke="{stroke}" stroke-width="{width}"/>'


def svg_circle(x, y, color, hollow=False):
    return f'<circle cx="{x:.2f}" cy="{y:.2f}" r="4" fill="{"white" if hollow else color}" stroke="{color}" stroke-width="1.6"/>'


def save_svg(path: Path, height, title, body):
    document = [f'<svg xmlns="http://www.w3.org/2000/svg" width="920" height="{height}" viewBox="0 0 920 {height}" role="img">',
                f"<title>{escape(title)}</title>", f'<rect width="920" height="{height}" fill="white"/>',
                '<g font-family="system-ui, sans-serif" fill="#192936">', svg_text(24, 34, title, 22, bold=True),
                *body, "</g></svg>"]
    path.write_text("\n".join(document) + "\n", encoding="utf-8")


def facets(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["execution"], row["workload"]].append(row)
    return sorted(groups.items())


def bounds(values):
    minimum = min([0, *values])
    maximum = max([0, *values])
    return minimum, maximum if maximum > minimum else minimum + 1


def rescale(value, limits, start, end):
    low, high = limits
    return start + (value - low) * (end - start) / (high - low)


def ticks(limits):
    low, high = limits
    return [low + (high - low) * index / 5 for index in range(6)]


def metric_plot(path, title, rows):
    body = [svg_text(24, 56, "Points are seed-level means across runs. Error bars show 95% confidence intervals when available.")]
    top = 90
    for (execution, workload), series in facets(rows):
        body.append(svg_text(24, top, f"{execution.title()} · {workload}", 15, bold=True))
        series.sort(key=lambda row: (list(COLORS).index(row["strategy"]), row["batch_size"] or row["interval_ms"] or 0))
        top += 26
        limits = bounds([row[key] for row in series for key in ("mean", "ci_low", "ci_high") if row[key] is not None])
        chart_end = top + len(series) * 23
        for tick in ticks(limits):
            x = rescale(tick, limits, 280, 880)
            body += [svg_line(x, top - 9, x, chart_end - 9), svg_text(x, chart_end + 10, f"{tick:.4g}", 11, "middle")]
        for index, row in enumerate(series):
            y = top + 23 * index + 6
            body.append(svg_text(24, y + 4, label(row)))
            unseen = row["mean"] is None
            if unseen:
                body.append(svg_text(286, y + 4, "No eligible observations", 11))
                continue
            color = COLORS[row["strategy"]]
            if row["ci_low"] is not None:
                x0, x1 = (rescale(row[field], limits, 280, 880) for field in ("ci_low", "ci_high"))
                body += [svg_line(x0, y, x1, y, color, 2), svg_line(x0, y - 4, x0, y + 4, color),
                         svg_line(x1, y - 4, x1, y + 4, color)]
            body.append(svg_circle(rescale(row["mean"], limits, 280, 880), y, color))
        top = chart_end + 52
    save_svg(path, max(top, 130), title, body)


def scatter_plot(path, title, rows, x_key, y_key, x_label, y_label):
    subtitle = ("Filled points are non-dominated. Hollow points are dominated. Objectives minimize both axes."
                if x_key == "cost_eth" else "Points show means across independent seeds. Confidence intervals are in statistics.csv.")
    body = [svg_text(24, 56, subtitle)]
    top = 90
    for (execution, workload), series in facets(rows):
        body.append(svg_text(24, top, f"{execution.title()} · {workload}", 15, bold=True))
        xl = bounds([row[x_key] for row in series])
        yl = bounds([row[y_key] for row in series])
        left, right, upper, bottom = 104, 625, top + 25, top + 212
        for tick in ticks(xl):
            x = rescale(tick, xl, left, right)
            body += [svg_line(x, upper, x, bottom), svg_text(x, bottom + 16, f"{tick:.4g}", 11, "middle")]
        for tick in ticks(yl):
            y = rescale(tick, yl, bottom, upper)
            body += [svg_line(left, y, right, y), svg_text(left - 7, y + 4, f"{tick:.4g}", 11, "end")]
        body += [svg_text(24, upper - 4, y_label, 11), svg_text((left + right) // 2, bottom + 35, x_label, 12, "middle")]
        by_strategy = defaultdict(list)
        for row in series:
            x = rescale(row[x_key], xl, left, right)
            y = rescale(row[y_key], yl, bottom, upper)
            by_strategy[row["strategy"]].append((x, y, row.get("dominated", False)))
        for index, (mode, points) in enumerate(by_strategy.items()):
            color = COLORS[mode]
            points.sort()
            if x_key != "cost_eth":
                for a, b in zip(points, points[1:]):
                    body.append(svg_line(a[0], a[1], b[0], b[1], color, 1.4))
            body.extend(svg_circle(x, y, color, dominated) for x, y, dominated in points)
            y = upper + 18 * index
            body += [svg_circle(653, y, color), svg_text(665, y + 4, mode.replace("_", " "), 12)]
        top += 283
    save_svg(path, max(top, 130), title, body)


def generate(sweep: Path | None, output: Path, hash_receipt: Path | None = None):
    output.mkdir(parents=True, exist_ok=True)
    if sweep is not None:
        plan = json.loads((sweep / "plan.json").read_text(encoding="utf-8"))
        runs = []
        for run_id, config in plan["plan"].items():
            path = sweep / "runs" / f"{run_id}.json"
            if not path.exists():
                runs.append({"run_id": run_id, "configuration": config, "status": "missing"})
                continue
            run = json.loads(path.read_text(encoding="utf-8"))
            if run["schema_version"] != SCHEMA_VERSION or run["configuration"] != config or run["source_commit"] != plan["source_commit"]:
                raise ValueError(f"Receipt does not match the recorded plan: {run_id}")
            runs.append(run)
        figures = output / "figures"
        figures.mkdir(exist_ok=True)
        stats = list(collect(runs))
        frontier = frontiers(stats)
        write_csv(output / "runs.csv", (run["configuration"] | {k: run.get(k) for k in (
            "run_id", "status", "error", "gas_source", "baseline_label", "source_commit", "confirmation_depth",
            "environment", "preparation_failures", "submission_errors")} | run.get("metrics", {}) for run in runs))
        for field, name, required in (
            ("event_timings", "events.csv", "position"), ("transactions", "transactions.csv", "transaction_hash"),
            ("fault_results", "faults.csv", "kind"),
        ):
            write_csv(output / name, ({"run_id": run["run_id"]} | row for run in runs for row in run.get(field, [])),
                      ("run_id", required))
        write_csv(output / "statistics.csv", stats, GROUP_KEYS)
        write_csv(output / "pareto.csv", frontier, (*GROUP_KEYS, "cost_eth", "mean_window_ms", "dominated"))
        for metric, title in PLOT_METRICS.items():
            metric_plot(figures / f"{metric}.svg", title, [row for row in stats if row["metric"] == metric])
        windows = [row for row in stats if row["metric"] == "tamper_mean_ms" and row["mean"] is not None]
        scatter_plot(figures / "window-by-batch-size.svg", "Tamper window by batch size",
                     [row for row in windows if row["batch_size"] is not None],
                     "batch_size", "mean", "Events per batch", "Mean window (ms)")
        scatter_plot(figures / "window-by-flush-interval.svg", "Tamper window by flush interval",
                     [row for row in windows if row["interval_ms"] is not None],
                     "interval_ms", "mean", "Flush interval (ms)", "Mean window (ms)")
        scatter_plot(figures / "cost-window-pareto.svg", "Estimated cost and tamper-window frontier", frontier,
                     "cost_eth", "mean_window_ms", "Estimated stream cost (ETH)", "Mean window (ms)")
    if hash_receipt is not None:
        benchmark = json.loads(hash_receipt.read_text(encoding="utf-8"))
        write_csv(output / "hash-cost.csv", benchmark["hash_rows"])
        write_csv(output / "anchor-cost.csv", benchmark["anchors"])
        write_csv(output / "anchor-storage.csv", ({"configuration": name} | slot
                  for name, trace in benchmark["anchor_traces"].items() for slot in trace["fixed_storage_slots"]))
        write_csv(output / "mitigation.csv", benchmark["mitigations"])
        write_csv(output / "digest-margin-source-status.csv", benchmark["margin_source_status"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--sweep", type=Path)
    cli.add_argument("--hash-receipt", type=Path)
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    if args.sweep is None and args.hash_receipt is None:
        cli.error("Provide at least one receipt source")
    generate(args.sweep, args.output, args.hash_receipt)


if __name__ == "__main__":
    main()
