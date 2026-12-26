# Frozen v1 baseline

The `v1-frozen` tag resolves to `2e98ef9269c0ff17b063709c7c46073649060eb7`.

| Suite | Scope | Recorded outcome |
| --- | --- | --- |
| Python with coverage | Existing v1 CI pytest selection and 80% line-coverage threshold | Exit 103. The `.venv` launcher was denied access to its Python 3.14 executable. Collection, test counts, and coverage are unavailable. [Log](pytest.log) |
| Hardhat | Existing Mocha ledger suite using installed dependencies and prebuilt artifacts | Exit 1. Node returned `uv_os_get_passwd` `ENOMEM` during Hardhat startup. Test counts are unavailable. [Log](hardhat.log) |

The Python selection follows the existing CI workflow and excludes `test_blockchain_local.py`, `test_blockchain_duplicate.py`, `test_sprint4_integration.py`, and `test_sprint5_real_persistence.py`, which require live RPC setup. The Hardhat command uses `--no-compile` to avoid compiler downloads.

Run these commands from the repository root in a PowerShell session with working access to the installed runtimes and without live service credentials. Save the test summaries and `baseline/python-coverage.json` alongside this record.

```powershell
$env:PYTHON_DOTENV_DISABLED = '1'
$env:CHAINFORENSIS_DATABASE_URL = 'sqlite:///:memory:'
$env:CHAINFORENSIS_API_KEY = 'test-api-key-for-ci'
$env:RECOVERY_ENGINE = 'rule_based'
$env:COVERAGE_FILE = Join-Path $env:TEMP ('chainforensics-v0-' + [guid]::NewGuid() + '.coverage')
& .\.venv\Scripts\python.exe -m pytest tests/ `
    --ignore=tests/test_blockchain_local.py `
    --ignore=tests/test_blockchain_duplicate.py `
    --ignore=tests/test_sprint4_integration.py `
    --ignore=tests/test_sprint5_real_persistence.py `
    --cov=chainforensics --cov-report=term-missing `
    --cov-report=json:baseline/python-coverage.json --cov-fail-under=80 -v

$env:DOTENV_CONFIG_PATH = Join-Path $PWD 'baseline/unused-test.env'
& .\node_modules\.bin\hardhat.cmd test mocha --no-compile
```

`manifest.sha256` contains lowercase SHA-256 digests and repository-relative paths in ordinal order. It covers the on-disk bytes of every file tracked by `v1-frozen`, plus `.vscode/launch.json` and `.vscode/tasks.json`, which are local to this workspace. Checkout line-ending conversion changes those bytes and therefore changes the checksum. `hardhat-tests/` was empty at freeze. These checksums apply only to protected repository files.
