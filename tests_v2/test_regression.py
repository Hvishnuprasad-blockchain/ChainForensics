import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests_v2.golden import canonical_json, compare_snapshot, strip_volatile
from tests_v2.import_boundary import check_import_boundary
from tests_v2.integrity import ROOT, manifest_path, protected_files, verify_integrity

FROZEN_API_FILE = "chainforensics/api/main.py"


@pytest.fixture(scope="module")
def captured_responses(tmp_path_factory):
    path = tmp_path_factory.mktemp("golden") / "responses.json"
    command = [sys.executable, "-m", "tests_v2.golden", "--capture", str(path)]
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=75)
    assert completed.returncode == 0, completed.stderr
    return path


def test_v1_api_matches_golden(captured_responses):
    compare_snapshot(json.loads(captured_responses.read_text(encoding="utf-8")))


def test_normalization_removes_only_correlation_identifiers():
    assert strip_volatile({"correlation_id": "random", "records": [{"correlation_id": "other", "count": 1}]}) == {
        "records": [{"count": 1}]
    }


def test_v1_does_not_import_v2():
    check_import_boundary(ROOT, protected_files())


def test_frozen_file_checksums():
    verify_integrity()


def _copy_file(name: str | Path, destination: Path) -> Path:
    target = destination / name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / name, target)
    return target


def test_tripwire_golden_rejects_mutated_response(captured_responses):
    original = captured_responses.read_bytes()
    try:
        responses = json.loads(original)
        responses["health"]["body"]["status"] = "v0-tripwire-mutation"
        captured_responses.write_text(canonical_json(responses), encoding="utf-8")
        with pytest.raises(AssertionError, match="Golden API response mismatch"):
            compare_snapshot(json.loads(captured_responses.read_text(encoding="utf-8")))
    finally:
        captured_responses.write_bytes(original)
    compare_snapshot(json.loads(captured_responses.read_text(encoding="utf-8")))


def test_tripwire_import_boundary_rejects_mutated_v1_import(tmp_path):
    path = _copy_file(FROZEN_API_FILE, tmp_path)
    original = path.read_bytes()
    check_import_boundary(tmp_path, [FROZEN_API_FILE])
    try:
        path.write_bytes(original + b"\nimport cf_v2\n")
        with pytest.raises(AssertionError, match="Frozen v1 imports v2: .* -> cf_v2"):
            check_import_boundary(tmp_path, [FROZEN_API_FILE])
    finally:
        path.write_bytes(original)
    check_import_boundary(tmp_path, [FROZEN_API_FILE])


def test_tripwire_checksum_rejects_mutated_v1_bytes(tmp_path):
    _copy_file(manifest_path(), tmp_path)
    for name in protected_files():
        _copy_file(name, tmp_path)
    verify_integrity(tmp_path)
    path = tmp_path / FROZEN_API_FILE
    original = path.read_bytes()
    try:
        path.write_bytes(original + b"\n# v0-checksum-tripwire\n")
        with pytest.raises(AssertionError, match=f"Protected checksum mismatch: {FROZEN_API_FILE}"):
            verify_integrity(tmp_path)
    finally:
        path.write_bytes(original)
    verify_integrity(tmp_path)
