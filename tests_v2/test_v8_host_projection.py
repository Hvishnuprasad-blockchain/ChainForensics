import pytest

from cf_v2.hash_provider import HashProvider
from cf_v2.threat_projection import ThreatProjection
from tests_v2.test_v7_correlation import build
from tests_v2.test_v8_recovery_evidence import T0, authority, host_bundle


@pytest.mark.parametrize("case", ["valid", "disabled", "revoked", "unauthorized", "incomplete", "inconsistent", "wrong_id"])
def test_host_fixture_journal_projection(tmp_path, case):
    journal, logger, _ = build(tmp_path, logger_clock=lambda: (T0 + 10) * 1_000_000)
    enrollment = None if case == "disabled" else authority(overrides={
        "host_observer": {"revoked_ms": T0 + 1}} if case == "revoked" else None)
    engine = ThreatProjection(tmp_path / "score.sqlite3", journal, HashProvider(), fixture_host_authority=enrollment)
    baseline, measurement, change, comparison = host_bundle(verdict="match" if case == "inconsistent" else "mismatch")
    asset = comparison.asset
    ident = engine.identity("host_integrity", asset.scope, asset.host, asset.asset, comparison.collection_run, comparison.evidence)
    payload = {"kind": "host_integrity_observation", "schema_version": 1, "comparison": comparison.model_dump(mode="json"),
               "baseline": baseline.model_dump(mode="json"), "measurement": measurement.model_dump(mode="json"),
               "change_control": change.model_dump(mode="json")}
    if case == "unauthorized":
        payload["measurement"]["issuer"] = "unenrolled"
    if case == "incomplete":
        del payload["change_control"]
    logger.accept("mismatched-id" if case == "wrong_id" else ident, payload)
    engine.step()
    answer = engine.get(ident)
    if case == "valid":
        assert answer["score"] == 77.5 and answer["threat_level"] == "Critical"
        assert answer["base_severity"] == 95 and answer["host_policy"] == "fixture_only"
        assert answer["evidence"]["digest"].startswith("sha512:") and "signature" not in answer
        assert len(answer["support_references"]) == 4
        assert engine.step() == 0 and engine.get(ident) == answer
    else:
        assert answer["status"] == "unscored" and "threat_level" not in answer
