"""Capture or compare stable HTTP responses from the frozen v1 API."""

import argparse
import difflib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cf_v2.flags import Flags, load_flags
from tests_v2.integrity import ROOT, verify_integrity

SNAPSHOT = ROOT / "baseline" / "v1-api-golden.json"
API_KEY = "v0-local-regression-test"
DETECTION = {
    "flow_id": "v0-fixed-flow",
    "timestamp": "2026-01-01T00:00:00Z",
    "source": {"ip": "192.0.2.10", "port": 12345},
    "destination": {"ip": "198.51.100.10", "port": 443},
    "attack_type": "PortScan",
    "confidence": 0.95,
    "raw_features": {},
}


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + "\n"


def strip_volatile(value):
    if isinstance(value, dict):
        return {key: strip_volatile(item) for key, item in value.items() if key != "correlation_id"}
    if isinstance(value, list):
        return [strip_volatile(item) for item in value]
    return value


def collect_responses() -> dict:
    """Run in a clean process so the frozen application's settings are isolated."""
    with TemporaryDirectory() as temporary:
        database_url = f"sqlite:///{(Path(temporary) / 'golden.db').as_posix()}"
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("V2_", "CHAINFORENSIS_"))}
        env.update(PYTHON_DOTENV_DISABLED="1", CHAINFORENSIS_API_KEY=API_KEY,
                   CHAINFORENSIS_DATABASE_URL=database_url, RECOVERY_ENGINE="rule_based")
        with patch.dict(os.environ, env, clear=True):
            if load_flags() != Flags():
                raise AssertionError("Golden capture requires default flags")
            from fastapi.testclient import TestClient

            from chainforensics.api.main import app
            from chainforensics.database.database import engine

            try:
                return _exercise_api(TestClient, app)
            finally:
                engine.dispose()


def _exercise_api(client_factory, app) -> dict:
    records = {}
    auth = {"x-api-key": API_KEY}
    with client_factory(app, raise_server_exceptions=False) as client:
        def record(name, response, expected_status):
            if response.status_code != expected_status:
                raise AssertionError(f"Golden case {name}: expected HTTP {expected_status}, got {response.status_code}")
            body = response.json()
            records[name] = {"status": response.status_code, "body": strip_volatile(body)}
            return body

        record("health", client.get("/health"), 200)
        record("authenticated_health", client.get("/protected-health", headers=auth), 200)
        record("missing_api_key", client.get("/protected-health"), 401)
        record("invalid_api_key", client.get("/protected-health", headers={"x-api-key": "invalid"}), 401)
        record("missing_incident", client.get("/incidents/" + "0" * 64, headers=auth), 404)
        record("invalid_detection", client.post("/detect", headers=auth, json={}), 422)
        record("empty_incidents", client.get("/incidents", headers=auth), 200)
        result = record("detection", client.post("/detect", headers=auth, json=DETECTION), 201)
        event_hash = result["incident"]["event_hash"]
        record("incident_replay", client.get(f"/incidents/{event_hash}", headers=auth), 200)
        record("incident_list", client.get("/incidents", headers=auth), 200)
    return records


def compare_snapshot(actual: dict, expected_path: Path = SNAPSHOT) -> None:
    expected = canonical_json(json.loads(expected_path.read_text(encoding="utf-8")))
    observed = canonical_json(actual)
    if observed != expected:
        diff = difflib.unified_diff(expected.splitlines(), observed.splitlines(),
                                    fromfile="golden", tofile="observed", lineterm="")
        raise AssertionError("Golden API response mismatch\n" + "\n".join(diff))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--record", action="store_true", help="Write the initial snapshot from checksum-verified v1")
    mode.add_argument("--capture", type=Path, help="Write current responses to a disposable file")
    args = parser.parse_args()
    if args.record:
        verify_integrity()
    target = SNAPSHOT if args.record else args.capture
    if target.exists():
        parser.error(f"Output already exists: {target}")
    responses = collect_responses()
    with target.open("x", encoding="utf-8", newline="\n") as output:
        output.write(canonical_json(responses))


if __name__ == "__main__":
    main()
