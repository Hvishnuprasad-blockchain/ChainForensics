"""Reproducible V7 campaign qualification on the approved labeled workload."""

import argparse
import json
import math
import os
import platform
import random
import sqlite3
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic_ns, sleep, time

from cf_v2.alerts import AlertConfig, AlertStore
from cf_v2.correlation import CampaignIncident, Correlation, CorrelationConfig
from cf_v2.gateway.auth import Credentials, SigningKey
from cf_v2.hash_provider import HashProvider, PayloadType
from cf_v2.monitoring import FlowRecord, RPCConfig, RPCMonitor, RPCTelemetry, ReplaySource, flow_detector
from tests_v2.test_v7_correlation import CHAIN, NOW, append, build, events, seed_links

SEEDS = (7, 17, 29)
LABELS = [("complete", 30), ("out_of_order", 15), ("partial", 15), ("mixed_benign", 20), ("missing_stage", 20),
          ("shared_ip", 20), ("ambiguous", 20), ("other_chain", 20)]
DATA = Path("data/raw/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
MODEL = Path("models/detector_v20260930_094917_79a45588df.joblib")
PLAN = Path("docs_v2/V7_MEASUREMENT_PLAN.md")


def manifest():
    definitions = []
    for kind, count in LABELS:
        for index in range(count):
            case = f"{kind}-{index:02d}"
            required = (0, 1, 2) if kind == "partial" else (0, 1, 2, 3) if kind in (
                "complete", "out_of_order") else ()
            definitions.append({"id": case, "stratum": kind, "case_number": index,
                                "constituents": [f"{case}-{i}" for i in required],
                                "stages": ["recon", "access", "execution", "impact"][:len(required)],
                                "restart": bool(required and index % 7 == 0)})
    return {"approval": "042e69f25af17d950cb876b2321f6b4391afd7b9", "seeds": SEEDS, "definitions": definitions,
            "recall_min": .95, "false_rate_max": .01, "campaign_p95_ms_max": 2000,
            "campaign_timeout_ms": 5000, "blind_p95_ms_max": 10000, "blind_max_ms": 12000,
            "pacing_ms": 25, "plan_digest": HashProvider().digest(PLAN.read_bytes(), PayloadType.EVIDENCE).hex}


def write_json(path, payload):
    path.write_text(json.dumps(payload, allow_nan=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def load_dataset():
    import pandas as pd
    import sklearn
    from chainforensics.features import FEATURE_COLUMNS
    from chainforensics.ingestion import _normalize_columns
    from chainforensics.model import load_detector

    if sklearn.__version__ != "1.9.1":
        raise RuntimeError("Expected the existing V5 detector compatibility environment")
    records = []
    read = 0
    with pd.read_csv(DATA, chunksize=256) as reader:
        for chunk in reader:
            frame, _ = _normalize_columns(chunk)
            label = next(key for key in frame if key.strip().casefold() == "label")
            benign = frame[label].astype(str).str.strip().str.casefold().eq("benign")
            for row_id, row in zip(frame.index[benign], frame.loc[benign, list(FEATURE_COLUMNS)].to_dict("records"),
                                   strict=True):
                records.append((int(row_id) + 1, row))
                if len(records) == 60:
                    break
            read += len(frame)
            if len(records) == 60:
                break
    if len(records) != 60:
        raise RuntimeError("The local CSV has fewer than 60 labeled benign rows")
    model = flow_detector(load_detector(MODEL))
    origin = ReplaySource("cicids2017", DATA.name)
    findings = [model(FlowRecord(f"cicids-background-{ident}", NOW + timedelta(milliseconds=index), origin, row))
                for index, (ident, row) in enumerate(records)]
    return {
        "source": DATA.name, "model": MODEL.name,
        "sha512": HashProvider().digest(DATA.read_bytes(), PayloadType.EVIDENCE).hex,
        "model_sha512": HashProvider().digest(MODEL.read_bytes(), PayloadType.EVIDENCE).hex,
        "rows_read": read, "benign_row_refs": [index for index, _ in records],
        "finding_count": sum(map(len, findings)),
    }, findings


def case_inputs(case, seed, dataset):
    key, kind, index = case["id"], case["stratum"], case["case_number"]
    items = list(events(key))
    options = {}
    noises = []
    if kind == "mixed_benign":
        benign = RPCTelemetry(id=key + "-rpc", ts=NOW, source=items[0].entity, kind="rpc_request",
                              method="eth_chainId")
        noises = [item for group in dataset[3 * index:3 * index + 3] for item in group]
        noises.extend(RPCMonitor(RPCConfig()).detect(benign))
        items = []
    elif kind == "partial":
        items = items[:3]
    elif kind == "missing_stage":
        del items[2]
    elif kind == "shared_ip":
        options["no_access"] = True
    elif kind == "ambiguous":
        options[("conflicting", "expired", "no_access")[index % 3]] = True
    elif kind == "other_chain":
        items[2] = items[2].model_copy(update={"details": items[2].details.model_copy(
            update={"chain_ref": "78:" + CHAIN.partition(":")[2]})})
    elif kind == "out_of_order":
        order = [2, 0, 1, 3] if (seed + index) % 2 else [1, 3, 2, 0]
        items = [items[i] for i in order]
    return items, options, noises


def trial(case, seed, dataset, root, *, paced=True):
    path, logger, store = build(root)
    baseline = AlertStore(root / "single-layer.sqlite3", AlertConfig())
    controls = []
    if case["stratum"] == "mixed_benign":
        stamp = int(time())
        credentials = Credentials("v7-local", "v7-local", SigningKey("fixture", bytes(range(64)), stamp - 1,
                                                                     stamp + 600))
        token = credentials.issue("fixture-observer", {"read"}, now=stamp)
        assert credentials.verify(token, stamp).subject == "fixture-observer"
        logger.accept(case["id"] + "-routine-anchor", {"kind": "fixture_authorized_evidence", "schema_version": 1})
        logger.run_ready()
        assert logger.commitments()[0].state == "confirmed"
        controls = ["approved_RPC_method", "verified_V4_principal", "authorized_V2_submission_and_commitment"]
    expected = case["constituents"]
    items, options, noises = case_inputs(case, seed, dataset)
    links = seed_links(logger, case["id"], events(case["id"]), **options) if items else ()
    policy = CorrelationConfig(issuers=frozenset({"fixture-authority"}), attestations=frozenset(links))
    state = root / "campaign.sqlite3"
    engine = Correlation(state, path, policy)
    first = monotonic_ns()
    eligible = None
    durable = None
    enqueue = None
    append(logger, noises)
    for observation in (*noises, *items):
        baseline.aggregate(observation)
    for index, event in enumerate(items):
        if paced:
            sleep(max(0., (first + index * 25_000_000 - monotonic_ns()) / 1e9))
        append(logger, [event])
        if index + 1 == len(items):
            eligible = monotonic_ns()
        engine.step(NOW)
        if eligible is not None:
            durable = monotonic_ns()
        engine.publish(logger, store)
        if eligible is not None:
            enqueue = monotonic_ns()
        if case["restart"] and index == 1:
            engine = Correlation(state, path, policy)
    if not items:
        engine.step(NOW)
        engine.publish(logger, store)
    with closing(sqlite3.connect(state)) as db:
        raw = [value for (value,) in db.execute("SELECT payload FROM campaign_state ORDER BY id")]
        incidents = [CampaignIncident.model_validate_json(value) for value in raw]
    thread_ids = sorted(group.id for group in store.snapshot(256) if group.detection_type == "v7_wallet_sequence")
    with closing(sqlite3.connect(baseline.path)) as db:
        baseline_ids = {row[0] for row in db.execute("SELECT event FROM v5_members")}
    match = [item for item in incidents if list(item.constituent_ids) == expected and list(item.stages) == case["stages"]
             and item.status == ("partial" if len(expected) == 3 else "complete") and item.rule_version == 1]
    matched = bool(expected and len(match) == 1 and match[0].id in thread_ids)
    elapsed = (durable - eligible) / 1e6 if matched else None
    if elapsed is not None and elapsed > 5000:
        matched, elapsed = False, None
    engine.step(NOW + timedelta(hours=2))
    engine.publish(logger, store)
    return {"id": case["id"], "seed": seed, "stratum": case["stratum"], "expected": expected,
            "expected_stages": case["stages"], "matched": matched, "incidents": len(incidents),
            "wrong_groups": len(incidents) - len(match), "duplicate_threads": max(0, len(thread_ids) - len(incidents)),
            "output": [item.model_dump(mode="json") for item in incidents], "threads": thread_ids,
            "correlate_ms": elapsed, "eligible_ns": eligible, "durable_ns": durable, "alert_enqueued_ns": enqueue,
            "waiting_ms": (eligible - first) / 1e6 if eligible is not None else None,
            "baseline_constituents": len(baseline_ids.intersection(expected)),
            "baseline_campaign_support": "unsupported",
            "normal_controls": controls,
            "provenance": "dataset replay and synthetic RPC" if noises or not items else "constructed observation sequence"}


def describe(samples):
    if not samples:
        return {"n": 0, "p95_ms": None, "median_ms": None, "max_ms": None, "timeouts": 0}
    ordered = sorted(math.inf if item is None else item for item in samples)
    n = len(ordered)
    def printable(value):
        return value if math.isfinite(value) else "infinite"
    return {"n": n, "p95_ms": printable(ordered[math.ceil(.95 * n) - 1]),
            "median_ms": printable((ordered[(n - 1) // 2] + ordered[n // 2]) / 2),
            "max_ms": printable(ordered[-1]), "timeouts": sum(item is None for item in samples)}


def summarize(rows):
    positive = [item for item in rows if item["expected"]]
    negative = [item for item in rows if not item["expected"]]
    matched = sum(item["matched"] for item in positive)
    false = sum(item["incidents"] for item in negative)
    latency = describe([item["correlate_ms"] for item in positive])
    duplicates = sum(item["duplicate_threads"] for item in rows)
    incorrect = sum(item["wrong_groups"] for item in positive)
    return {
        "positive": len(positive), "matched": matched, "misses": [item["id"] for item in positive if not item["matched"]],
        "negative": len(negative), "false_campaigns": false, "false_scenarios": [item["id"] for item in negative
                                                                                if item["incidents"]],
        "duplicate_threads": duplicates, "incorrect_groups": incorrect, "latency": latency,
        "baseline_constituents": sum(item["baseline_constituents"] for item in rows),
        "baseline_expected_constituents": sum(len(item["expected"]) for item in rows),
        "baseline_campaigns": "unsupported", "passes": matched * 100 >= 95 * len(positive)
        and false * 100 <= len(negative) and isinstance(latency["p95_ms"], (int, float)) and latency["p95_ms"] <= 2000
        and duplicates == 0 and incorrect == 0,
    }


def stable(row):
    return row["output"], row["threads"]


def execute(out, registered):
    if json.loads(registered.read_text(encoding="utf-8")) != json.loads(json.dumps(manifest())):
        raise RuntimeError("Approved manifest changed before qualification")
    out.mkdir(parents=True, exist_ok=True)
    provenance, dataset = load_dataset()
    write_json(out / "dataset.json", provenance)
    write_json(out / "runtime.json", {"python": platform.python_version(), "release": platform.release(),
                                     "cpu_count": os.cpu_count(), "platform": platform.machine()})
    definitions = manifest()["definitions"]
    cases = {case["id"]: case for case in definitions}
    results = []
    with TemporaryDirectory(prefix="cf-v7-warm-") as tmp:
        trial({"id": "warm", "stratum": "complete", "stages": [], "constituents": [],
               "case_number": 0, "restart": False}, 7, dataset, Path(tmp), paced=False)
    with (out / "campaign-trials.jsonl").open("x", encoding="utf-8") as receipts:
        for seed in SEEDS:
            indexed = definitions[:]
            random.Random(seed).shuffle(indexed)
            turn = []
            for case in indexed:
                with TemporaryDirectory(prefix="cf-v7-trial-") as tmp:
                    result = trial(case, seed, dataset, Path(tmp))
                receipts.write(json.dumps(result, allow_nan=False, sort_keys=True) + "\n")
                receipts.flush()
                turn.append(result)
            write_json(out / f"campaign-{seed}.json", summarize(turn))
            results.extend(turn)
    positive = [row for row in results if row["expected"] and row["seed"] == 7][:20]
    negative = [row for row in results if not row["expected"] and row["seed"] == 7][:20]
    differences = []
    with (out / "determinism.jsonl").open("x", encoding="utf-8") as receipts:
        for repeat in range(3):
            for reference in (*positive, *negative):
                with TemporaryDirectory(prefix="cf-v7-replay-") as tmp:
                    current = trial(cases[reference["id"]], 7, dataset, Path(tmp), paced=False)
                matches = stable(reference) == stable(current)
                receipts.write(json.dumps({"id": reference["id"], "repeat": repeat, "matches": matches}) + "\n")
                if not matches:
                    differences.append(reference["id"])
    report = summarize(results) | {
        "deterministic_replays": 120, "replay_differences": differences,
        "run_passes": all(summarize([item for item in results if item["seed"] == seed])["passes"] for seed in SEEDS),
    }
    write_json(out / "campaign-summary.json", report)
    return 0 if report["passes"] and report["run_passes"] and not differences else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("register", "campaign"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    out = args.directory
    out.mkdir(parents=True, exist_ok=True)
    registered = out / "manifest.json"
    if args.phase == "register":
        with registered.open("x", encoding="utf-8") as stream:
            json.dump(manifest(), stream, indent=2, sort_keys=True)
            stream.write("\n")
        return 0
    return execute(out, registered)


if __name__ == "__main__":
    raise SystemExit(main())
