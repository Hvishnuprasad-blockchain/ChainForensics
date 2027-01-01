import pytest

from cf_v2.hash_provider import HashProvider
from cf_v2.threat_projection import ThreatProjection
from tests_v2.test_v7_correlation import build
from tests_v2.test_v8_recovery_evidence import ASSET, T0, authority, host_bundle


@pytest.mark.parametrize("enrollment_override", [
    {"scope": "other-deployment"},
    {"destination": ASSET.model_copy(update={"asset": "other-asset"}).enrollment_destination()},
], ids=["deployment", "asset"])
def test_authenticated_host_measurement_outside_enrollment_stays_unscored(tmp_path, enrollment_override):
    journal, logger, _ = build(tmp_path, logger_clock=lambda: (T0 + 10) * 1_000_000)
    baseline, measurement, change_control, comparison = host_bundle()
    engine = ThreatProjection(tmp_path / "score.sqlite3", journal, HashProvider(),
                              fixture_host_authority=authority(overrides={"host_observer": enrollment_override}))
    incident = engine.identity("host_integrity", ASSET.scope, ASSET.host, ASSET.asset,
                               comparison.collection_run, comparison.evidence)
    logger.accept(incident, {"kind": "host_integrity_observation", "schema_version": 1,
                            "baseline": baseline.model_dump(mode="json"),
                            "measurement": measurement.model_dump(mode="json"),
                            "change_control": change_control.model_dump(mode="json"),
                            "comparison": comparison.model_dump(mode="json")})
    engine.step()
    result = engine.get(incident)
    assert result["status"] == "unscored"
    assert "threat_level" not in result
