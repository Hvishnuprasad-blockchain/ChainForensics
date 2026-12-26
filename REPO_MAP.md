# ChainForensics repository map

## Frozen v1

`v1-frozen` points to `2e98ef9269c0ff17b063709c7c46073649060eb7`. The Slice 1 integrity manifest covers its 105 tracked files and two local VS Code files.

| Paths | Contents |
| --- | --- |
| `chainforensics/`, `contracts/`, `dashboard/` | Python application, Solidity ledger, and dashboard |
| `evaluation/`, `data/`, `docs/`, `ARCHITECTURE.md`, `SECURITY.md`, `ChainForensics_Comprehensive_Research_Report.docx` | Evaluation, tracked data, and v1 reference material |
| `tests/`, `test/ForensicLedger.test.js`, `conftest.py`, `pytest.ini`, `hardhat-tests/` | Python and Hardhat tests and configuration. `hardhat-tests/` was empty at freeze. |
| `.github/`, `.vscode/launch.json`, `.vscode/tasks.json` | v1 CI and local editor configuration |
| `.gitignore`, `Dockerfile`, `hardhat.config.js`, `package.json`, `package-lock.json`, `requirements.txt` | Build and dependency configuration |
| `scripts/`, `types/`, `run_live_system.py`, `load_test_detect.py`, `load_test_report.json`, `coverage.json`, `logs/training_runs.jsonl` | Scripts, contract types, and tracked outputs |

## Sprint V0 additions

| Path | Purpose |
| --- | --- |
| `REPO_MAP.md` | Inventory of frozen v1 paths and additive files |
| `baseline/README.md` | Baseline commands, outcomes, and manifest scope |
| `baseline/manifest.sha256` | SHA-256 file-integrity checksums |
| `baseline/pytest.log` | Python suite and coverage startup output |
| `baseline/hardhat.log` | Hardhat suite startup output |
| `baseline/hardhat-linux.log` | Full contract baseline output and exit code from Ubuntu WSL 2 |
| `baseline/pytest-linux.log` | Full Python baseline output, warnings, and exit code from Ubuntu WSL 2 |
| `baseline/python-coverage.json` | Machine-readable Python statement coverage from the Linux run |
| `baseline/linux-pip-freeze.txt` | Resolved Python dependency versions for the Linux run |
| `baseline/linux-pip-install.json` | Python package download provenance and digests for the Linux run |
| `coverage_matrix.json` | Empty requirements coverage matrix |
| `docs_v2/PROGRESS.md` | Sprint status and Slice 1 handoff |
