import subprocess
import sys

import pytest

from scripts_v2.generate_coverage_matrix import ROOT

INVENTORY = ROOT / "docs_v2/ATTACK_SURFACE.md"
SCRIPT = ROOT / "scripts_v2/generate_coverage_matrix.py"


def test_committed_coverage_matrix_matches_inventory():
    result = subprocess.run([sys.executable, SCRIPT, "--check"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("column", "field"),
    [(2, "prevent_control"), (3, "detect_control"), (4, "owning_sprint"), (5, "test_id")],
)
def test_missing_coverage_field_fails_and_restoration_passes(tmp_path, column, field):
    inventory = INVENTORY.read_text(encoding="utf-8")
    row = next(line for line in inventory.splitlines() if line.startswith("| Python and npm dependencies"))
    columns = row.split("|")
    columns[column + 1] = " "

    copy = tmp_path / "ATTACK_SURFACE.md"
    progress = tmp_path / "PROGRESS.md"
    progress.write_text("| V0 | APPROVED. |\n| V1 | APPROVED. |\n", encoding="utf-8")
    output = tmp_path / "coverage_matrix.json"
    command = [sys.executable, SCRIPT, "--inventory", copy, "--progress", progress, "--output", output]
    copy.write_text(inventory.replace(row, "|".join(columns), 1), encoding="utf-8")
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 1
    assert f"missing {field}" in result.stderr
    assert not output.exists()

    copy.write_text(inventory, encoding="utf-8")
    restored = subprocess.run(command, capture_output=True, text=True)
    assert restored.returncode == 0, restored.stderr
    assert output.read_text(encoding="utf-8") == (ROOT / output.name).read_text(encoding="utf-8")
