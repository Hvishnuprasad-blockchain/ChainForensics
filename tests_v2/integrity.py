"""Verify the frozen repository file bytes against the Slice 1 manifest."""

import hashlib
import os
import re
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = Path("baseline/manifest.sha256")
REVISED_MANIFEST = Path("baseline/v1-revised.sha256")
FROZEN_COUNT = 107
MANIFEST_ROW = re.compile(r"([0-9a-f]{64})  ([^\\:\r\n]+)")


def manifest_path() -> Path:
    return REVISED_MANIFEST if os.environ.get("CF_TEST_BASELINE") == "corrected" else MANIFEST


def protected_files(root: Path = ROOT) -> dict[str, str]:
    records = {}
    for line in (root / manifest_path()).read_text(encoding="utf-8").splitlines():
        match = MANIFEST_ROW.fullmatch(line)
        if match is None:
            raise AssertionError("Malformed protected-file manifest row")
        digest, name = match.groups()
        path = PurePosixPath(name)
        if path.is_absolute() or path.as_posix() != name or ".." in path.parts or name in records:
            raise AssertionError(f"Invalid protected path: {name}")
        records[name] = digest
    if len(records) != FROZEN_COUNT or list(records) != sorted(records):
        raise AssertionError("Protected-file manifest must contain 107 distinct, sorted entries")
    return records


def verify_integrity(root: Path = ROOT) -> None:
    for name, expected in protected_files(root).items():
        path = root / name
        if not path.is_file():
            raise AssertionError(f"Protected file missing: {name}")
        with path.open("rb") as handle:
            actual = hashlib.file_digest(handle, "sha256").hexdigest()
        if expected != actual:
            raise AssertionError(f"Protected checksum mismatch: {name}")


if __name__ == "__main__":
    verify_integrity()
    print(f"Verified {FROZEN_COUNT} protected files")
