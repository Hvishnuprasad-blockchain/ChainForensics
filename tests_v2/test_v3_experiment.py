from dataclasses import replace

import pytest

from scripts_v2 import v3_experiment as experiment


def config(strategy="synchronous", **options):
    return experiment.Configuration(17, "steady", 5, 24, 5, strategy, "simulation", 20, **options)


def test_seed_configuration_reproducibility():
    synchronous = config()
    merkle = config("merkle_batched", batch_size=2)
    assert experiment.workload(synchronous) == experiment.workload(merkle)
    assert experiment.workload(synchronous) != experiment.workload(replace(synchronous, seed=18))
    assert experiment.workload(synchronous) != experiment.workload(replace(synchronous, workload="bursty"))
    expected = experiment.run(merkle)
    assert expected == experiment.run(merkle)
    assert expected["status"] == "complete"
    assert expected["metrics"]["transaction_count"] == 8
    assert expected["metrics"]["committed_events"] == 5
    assert [row["digest"] for row in expected["event_timings"]] == [
        row["digest"] for row in experiment.run(synchronous)["event_timings"]
    ]


def test_eligible_faults_use_confirmed_reference_and_skip_pre_ack(monkeypatch):
    ms = experiment.MILLISECOND
    monkeypatch.setattr(experiment, "workload", lambda _: (
        [experiment.Arrival(0, "a", "one"), experiment.Arrival(20 * ms, "b", "two")],
        [experiment.Fault(ms, 1, "modify"), experiment.Fault(ms, 2, "delete"),
         experiment.Fault(50 * ms, 1, "modify"), experiment.Fault(52 * ms, 2, "delete")],
    ))
    result = experiment.run(replace(config("merkle_batched", batch_size=2), events=2))
    assert result["status"] == "complete"
    early, missing_target, altered, deleted = result["fault_results"]
    assert early["phase"] == "pre_commit"
    assert not early["event_anchor_confirmed_at_injection"]
    assert missing_target["phase"] == "ineligible"
    assert altered["phase"] == deleted["phase"] == "post_commit"
    assert "record_altered" in altered["first_findings"]
    assert "record_missing" in deleted["first_findings"]
    assert result["metrics"]["eligible_modification"] == 2
    assert result["metrics"]["eligible_deletion"] == 1
    assert result["metrics"]["pre_commit_undetected_deletion_rate"] is None
    assert result["metrics"]["undetected_deletion_rate"] == 0.0


def test_no_eligible_injections_have_no_rate():
    result = experiment.run(replace(config(), injected_faults=0))
    assert result["metrics"]["eligible_modification"] == 0
    assert result["metrics"]["undetected_modification_rate"] is None
    assert result["metrics"]["throughput_events_s"] > 0
    assert result["metrics"]["gas_per_event"] == 122779
    assert result["metrics"]["estimated_cost_eth"] == pytest.approx(5 * 122779 * 20e-9)
