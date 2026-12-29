"""Validate the attack-surface inventory and render its coverage matrix."""

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIELDS = ("entry_point", "example_attacks", "prevent_control", "detect_control",
          "owning_sprint", "test_id", "status")
HEADER = "| Entry point | Example attacks | Prevent control | Detect control | Owning sprint | Test ID | Status |"
SPRINT = re.compile(r"V(?:0|[1-9][0-9]*)")
APPROVED = re.compile(r"^\|\s*(V[0-9]+)\s*\|\s*APPROVED(?=\s|[.|])", re.MULTILINE)


def render(inventory: str, progress: str) -> str:
    approved = set(APPROVED.findall(progress))
    if "V0" not in approved:
        raise ValueError("Sprint progress is missing the approved V0 row")

    _, header, table = inventory.partition(HEADER + "\n")
    lines = table.splitlines()
    if not header or not lines or not re.fullmatch(r"\|(?:\s*---\s*\|){7}", lines[0]):
        raise ValueError("Attack-surface inventory table is missing or malformed")

    rows = []
    entries = set()
    test_ids = set()
    for line in lines[1:]:
        if not line.startswith("|"):
            break
        columns = [value.strip() for value in line.split("|")[1:-1]]
        if not line.endswith("|") or len(columns) != len(FIELDS):
            raise ValueError("Attack-surface inventory row must have seven columns")
        row = dict(zip(FIELDS, columns, strict=True))
        entry = row["entry_point"]
        sprint = row["owning_sprint"]
        test_id = row["test_id"]
        required = FIELDS if sprint in approved else tuple(field for field in FIELDS if field != "test_id")
        for field in required:
            if not row[field] or row[field] in {"-", "—"}:
                raise ValueError(f"{entry or 'Unnamed entry point'}: missing {field}")
        if not SPRINT.fullmatch(sprint):
            raise ValueError(f"{entry}: invalid owning_sprint")
        if entry in entries:
            raise ValueError(f"{entry}: duplicate entry point")
        if test_id and (not re.fullmatch(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+", test_id) or test_id in test_ids):
            raise ValueError(f"{entry}: invalid or duplicate test_id")
        entries.add(entry)
        test_ids.add(test_id)
        rows.append(row)

    if not rows:
        raise ValueError("Attack-surface inventory table is empty")
    return json.dumps({"schema_version": 1, "rows": rows}, ensure_ascii=False, indent=2) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=ROOT / "docs_v2/ATTACK_SURFACE.md")
    parser.add_argument("--progress", type=Path, default=ROOT / "docs_v2/PROGRESS.md")
    parser.add_argument("--output", type=Path, default=ROOT / "coverage_matrix.json")
    parser.add_argument("--check", action="store_true", help="verify output without writing it")
    args = parser.parse_args()
    try:
        expected = render(args.inventory.read_text(encoding="utf-8"), args.progress.read_text(encoding="utf-8"))
        if args.check:
            if args.output.read_text(encoding="utf-8") != expected:
                raise ValueError("Coverage matrix is stale. Regenerate it from the inventory.")
        else:
            args.output.write_text(expected, encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Coverage matrix validation failed: {exc}\n")
    print(f"Coverage matrix {'verified' if args.check else 'generated'} ({len(json.loads(expected)['rows'])} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
