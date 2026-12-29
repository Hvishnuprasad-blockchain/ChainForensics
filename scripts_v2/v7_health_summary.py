"""Summarize independent sink measurements without excluding missing trials."""

import json
import sys
from pathlib import Path

from scripts_v2.v7_measure import describe

COHORT = {
    "main_alerts", "correlation_reader", "campaign_publisher", "wallet_watcher", "wallet_delivery",
    "flow_detector", "flow_replay", "rpc_detector", "telegram_delivery", "telegram_poller",
    "smtp_delivery", "desktop_delivery", "sentinel_importer",
}
GATEWAY = {"gateway", "upstream", "v1_detector", "alert_stream", "gateway_evidence", "anchoring_writer", "main_alerts"}
UPSTREAM = {"upstream", "v1_detector", "alert_stream"}
THRESHOLDS = {"flow_detector", "flow_replay", "wallet_watcher", "anchoring_writer", "main_alerts", "telegram_delivery"}


def read_trials(path):
    results = []
    missing = []
    invalid = []
    for trial in range(3):
        expected = {
            f"main_alerts-{trial}.json": {"main_alerts"},
            f"anchoring_writer-{trial}.json": {"anchoring_writer"},
            f"cohort-file-{trial}.json": COHORT | {"rpc_jsonl"},
            f"cohort-capture-{trial}.json": COHORT | {"rpc_capture"},
            f"gateway-gateway-{trial}.json": GATEWAY,
            f"gateway-upstream-{trial}.json": UPSTREAM,
            f"thresholds-{trial}.json": THRESHOLDS,
        }
        for name, required in expected.items():
            try:
                receipt = json.loads((path / name).read_text(encoding="utf-8"))
            except FileNotFoundError:
                receipt = []
            receipts = [receipt] if isinstance(receipt, dict) else receipt
            identified = {entry["component"]: entry for entry in receipts}
            if len(identified) != len(receipts) or identified.keys() - required:
                invalid.append(name)
            for component in sorted(required):
                entry = identified.get(component)
                if not entry or entry.get("trial") != trial or not entry.get("recovered"):
                    missing.append(f"{name}:{component}")
                    results.append((trial, None))
                    continue
                elapsed = entry.get("latency_ms")
                if not isinstance(elapsed, (int, float)) or not 0 <= elapsed <= 12000:
                    invalid.append(f"{name}:{component}")
                    elapsed = None
                results.append((trial, elapsed))
    return results, missing, invalid


def passes(metrics):
    p95, top = metrics["p95_ms"], metrics["max_ms"]
    return isinstance(p95, (int, float)) and p95 <= 10000 and isinstance(top, (int, float)) and top <= 12000


def main():
    results, missing, invalid = read_trials(Path(sys.argv[1]))
    pooled = describe([value for _, value in results])
    runs = [describe([value for trial, value in results if trial == seed]) for seed in range(3)]
    passed = not missing and not invalid and passes(pooled) and all(map(passes, runs))
    print(json.dumps({"metrics": pooled, "per_run": runs, "missing_or_unrecovered": missing,
                      "invalid_or_late": invalid, "passes": passed}, indent=2, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
