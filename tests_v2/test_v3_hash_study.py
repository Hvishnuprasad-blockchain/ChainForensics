from scripts_v2 import v3_hash_study as study


def test_benchmark_records_hashing_serialization_and_repetitions(monkeypatch):
    monkeypatch.setattr(study, "PAYLOAD_ITERATIONS", {128: 3})
    monkeypatch.setattr(study, "WARM_UP", 1)
    monkeypatch.setattr(study, "REPETITIONS", 2)
    samples, support = study.benchmark_hash()
    assert support["sha512"] == support["sha256"] == "available"
    assert {row["mode"] for row in samples} == {"raw_hash", "framed_hash", "canonical_serialization", "framed_dual_hash"}
    for row in samples:
        assert len(row["sample_ns_per_operation"]) == 2
        assert row["iterations_per_repetition"] == 3
        assert row["median_ns"] > 0
    margin = study.margin_status(support)
    assert margin[0]["digest_bits"] == 512
    assert margin[-1]["digest_bits"] == 256
    assert all(row["theoretical_quantum_collision"] == "TODO-VERIFY" for row in margin)
