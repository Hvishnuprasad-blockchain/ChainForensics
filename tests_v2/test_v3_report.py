import csv
import json
import xml.etree.ElementTree as xml

import pytest

from scripts_v2.v3_experiment import BASELINE_LABEL, percentile95
from scripts_v2.v3_report import confidence, generate, pareto
from scripts_v2.v3_sweep import main


def test_known_answer_statistics_and_empty_samples():
    assert percentile95([1, 2, 3, 4, 5]) == pytest.approx(4.8)
    assert percentile95([4]) == 4
    assert percentile95([]) is None
    expected = confidence([1, 2, 3, 4, 5])
    assert expected == pytest.approx({"n": 5, "mean": 3, "sd": 1.58113883,
                                     "ci_low": 1.03675684, "ci_high": 4.96324316})
    assert confidence([])["mean"] is None
    assert confidence([None])["n"] == 0
    assert confidence([2, None])["ci_low"] is None


def test_pareto_ties_and_strict_dominance():
    values = [{"cost_eth": x, "mean_window_ms": y} for x, y in [(1, 3), (2, 2), (2, 2), (2, 4), (1, 5)]]
    assert [point["dominated"] for point in pareto(values)] == [False, False, False, True, True]


def test_resumable_sweep_csv_schema_and_svg(tmp_path, monkeypatch):
    # The cumulative gate runs tests from a committed archive without Git metadata.
    monkeypatch.setattr("scripts_v2.v3_sweep.source_commit", lambda: "test-source-revision")
    args = ["--output", str(tmp_path), "--seed-count", "1", "--first-seed", "17", "--execution", "simulation",
            "--events", "4", "--payload-bytes", "32", "--faults", "8", "--batch-sizes", "2",
            "--flush-intervals-ms", "10", "--gas-price-gwei", "20"]
    assert main(args) == 0
    original = {p: p.stat().st_mtime_ns for p in (tmp_path / "runs").glob("*.json")}
    assert len(original) == 10
    assert main(args) == 0
    assert all(p.stat().st_mtime_ns == time for p, time in original.items())
    assert json.loads((tmp_path / "sweep-status.json").read_text())["reused"] == 10

    report = tmp_path / "report"
    generate(tmp_path, report)
    with (report / "runs.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 10
    assert all(row["gas_price_gwei"] == "20.0" and json.loads(row["environment"])["python"] for row in rows)
    assert {row["baseline_label"] for row in rows if row["strategy"] == "async_baseline"} == {BASELINE_LABEL}
    for name in ("events.csv", "transactions.csv", "faults.csv", "statistics.csv", "pareto.csv"):
        with (report / name).open(newline="", encoding="utf-8") as handle:
            assert len(list(csv.DictReader(handle))) > 0
    plots = list((report / "figures").glob("*.svg"))
    assert len(plots) == 12
    assert all(xml.parse(figure).getroot().tag == "{http://www.w3.org/2000/svg}svg" for figure in plots)
