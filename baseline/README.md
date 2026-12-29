# Frozen v1 baseline

The `v1-frozen` tag resolves to `2e98ef9269c0ff17b063709c7c46073649060eb7`.

## Verified Ubuntu WSL 2 baseline

| Suite | Passed / collected | Exit code | Result |
| --- | --- | --- | --- |
| Hardhat Mocha | 7 / 7 | 0 | [Test log](hardhat-linux.log) |
| Full pytest suite | 141 / 141 | 0 | 35.88 seconds. [Test log](pytest-linux.log) |
| Python statement coverage | 1,426 / 1,721 | 0 | 82.86%, meeting the 80% threshold. [Coverage JSON](python-coverage.json) |

Pytest counted one `StarletteDeprecationWarning` from `fastapi.testclient` for using `httpx` with Starlette's test client. The same log contains eight `ResourceWarning` messages for unclosed SQLite connections outside the pytest warning summary. The log contains no allocation traceback to identify where those connections were opened. Both suites exited successfully.

The [pip install report](linux-pip-install.json) records Linux and Python 3.14.4. Its 72 package versions match the [pip freeze](linux-pip-freeze.txt), and each download entry records a SHA-256 digest. The pytest log reports pytest 9.2.0 for this Linux run.

All 107 protected SHA-256 entries were reverified against the Windows working copy. The protected Git diff against `v1-frozen` was empty.

## Sprint V0 cumulative gate

Both the [gate-start table](v0-gate/gate-start.md) and the [gate-end table](v0-gate/recheck/gate-end.md) show exit 0 for all seven checks. Each run passed 7 Hardhat tests, 141 v1 pytest tests, the golden API comparison, and 54 v2 pytest tests. The V2 hashing-rule stub accounted for the one intentional skip. All three v2 mutation demonstrations passed at Slice 2 and were included in both cumulative runs.

Gate-end Python coverage was 82.86% for v1 and 98.65% for v2, meeting the 80% and 85% thresholds. V2 flag coverage was 100%. The v1 pytest run counted one Starlette deprecation warning. The earlier baseline log also recorded eight SQLite `ResourceWarning` messages outside the pytest warning summary.

The [initial security scan](v0-gate/exit-codes.txt) blocked gate end. The [recheck](v0-gate/recheck/exit-codes.txt) passed with nine reviewed matches and zero unresolved in each Gitleaks scope. The [dependency audit](v0-gate/pip-audit.log) exited 0 and reported no known vulnerabilities. The [secret review](../docs_v2/V0_SECRET_REVIEW.md) documents the five placeholders and four public Hardhat fixtures. The hosted CI workflow was syntax-checked locally. The recorded runtime and security results came from Ubuntu WSL 2.

## Historical Windows startup attempts

| Suite | Scope | Recorded outcome |
| --- | --- | --- |
| Python with coverage | Existing v1 CI pytest selection and 80% line-coverage threshold | Exit 103. The `.venv` launcher was denied access to its Python 3.14 executable. Collection, test counts, and coverage are unavailable. [Log](pytest.log) |
| Hardhat | Existing Mocha ledger suite using installed dependencies and prebuilt artifacts | Exit 1. Node returned `uv_os_get_passwd` `ENOMEM` during Hardhat startup. Test counts are unavailable. [Log](hardhat.log) |

The initial Python command used the existing CI selection. The full manual run below includes the four RPC-dependent test files that CI excludes.

## Startup diagnosis

- The logs above capture the original sandbox failures. A manual PowerShell session subsequently verified Python 3.14.2, pytest 9.1.1, Node.js 25.6.1, and Windows account lookup.
- In that manual session, Hardhat 3.18.0 returned HHE200 while loading the built-in `node` task. A direct import of the installed Windows EDR native binary returned `ERR_DLOPEN_FAILED` with `An Application Control policy has blocked this file.` Hardhat's plugin error wraps this native-load failure.

## Administrator review

| Item | Recorded value |
| --- | --- |
| Installed package | `@nomicfoundation/edr-win32-x64-msvc@0.22.0` for Windows x64, matching Hardhat 3.18.0's locked EDR version |
| Blocked file | `node_modules/@nomicfoundation/edr-win32-x64-msvc/edr.win32-x64-msvc.node` (28,185,088 bytes) |
| Installed file SHA-256 | `e30794aeec5d4d8be687f48b21e0fc30fa16e2e0ee93868a5d7b4a2bbf10fec4` |
| Authenticode status | `NotSigned` |
| Locked npm archive | [Registry tarball recorded in `package-lock.json`](https://registry.npmjs.org/@nomicfoundation/edr-win32-x64-msvc/-/edr-win32-x64-msvc-0.22.0.tgz) |
| Lockfile archive integrity | `sha512-fKqT26zGwnISIYvJcY/yINfyaKMZKLxg2eNpLij752Hl75552ysOo8+SkADd/q5J9DXdFryNJ+CFOXCDKWJ/Ig==` |

The SHA-512 value covers the compressed npm archive. The SHA-256 value covers the installed `.node` file. The sandbox denied access to the npm cache, so a byte-for-byte comparison with the archive member remains pending. For independent verification, compare the trusted archive's SHA-512 digest in Base64 with the lockfile value, then compare the SHA-256 of `package/edr.win32-x64-msvc.node` inside that archive with the installed-file digest above.

## Full manual baseline

Use two regular Windows PowerShell windows with access to the installed runtimes and existing Hardhat artifacts. Start the local Hardhat node in the first window and leave it running.

```powershell
Set-Location -LiteralPath 'D:\project copy\ChainForensics'
$env:DOTENV_CONFIG_PATH = Join-Path $PWD 'baseline/unused-test.env'
& .\node_modules\.bin\hardhat.cmd node
```

In the second window, run the contract suite, deploy to the local node, and run pytest with all test files. Use account #0 from the local node and the address printed by the deploy command.

```powershell
Set-Location -LiteralPath 'D:\project copy\ChainForensics'
$env:DOTENV_CONFIG_PATH = Join-Path $PWD 'baseline/unused-test.env'
& .\node_modules\.bin\hardhat.cmd test --no-compile 2>&1 |
    Tee-Object -FilePath .\baseline\hardhat-manual.log
$hardhatExit = $LASTEXITCODE
"Hardhat exit code = $hardhatExit"

& .\node_modules\.bin\hardhat.cmd run scripts/deploy.js --network localhost --no-compile
if ($LASTEXITCODE -ne 0) { throw 'Local deployment failed' }

$env:PYTHON_DOTENV_DISABLED = '1'
$env:CHAINFORENSIS_RPC_URL = 'http://127.0.0.1:8545'
$env:CHAINFORENSIS_PRIVATE_KEY = Read-Host 'Local Hardhat account #0 private key'
$env:CHAINFORENSIS_CONTRACT_ADDRESS = Read-Host 'Deployed local ForensicLedger address'
$testDb = Join-Path $env:TEMP ('chainforensics-v0-' + [guid]::NewGuid() + '.db')
$env:CHAINFORENSIS_DATABASE_URL = 'sqlite:///' + ($testDb -replace '\\', '/')
$env:CHAINFORENSIS_API_KEY = 'test-api-key-for-ci'
$env:RECOVERY_ENGINE = 'rule_based'
$env:COVERAGE_FILE = Join-Path $env:TEMP ('chainforensics-v0-' + [guid]::NewGuid() + '.coverage')
& .\.venv\Scripts\python.exe -m pytest tests/ `
    --cov=chainforensics --cov-report=term-missing `
    --cov-report=json:baseline/python-coverage.json --cov-fail-under=80 -v 2>&1 |
    Tee-Object -FilePath .\baseline\pytest-manual.log
$pytestExit = $LASTEXITCODE
"Pytest exit code = $pytestExit"
```

Share the exit codes and the last 15 lines of each log after the run. The coverage JSON stays in `baseline/` for verification.

```powershell
Get-Content -LiteralPath .\baseline\hardhat-manual.log -Tail 15
Get-Content -LiteralPath .\baseline\pytest-manual.log -Tail 15
```

`manifest.sha256` contains lowercase SHA-256 digests and repository-relative paths in ordinal order. It covers the on-disk bytes of every file tracked by `v1-frozen`, plus `.vscode/launch.json` and `.vscode/tasks.json`, which are local to this workspace. Checkout line-ending conversion changes those bytes and therefore changes the checksum. `hardhat-tests/` was empty at freeze. These checksums apply only to protected repository files.

## Full baseline on Ubuntu WSL 2

Run these commands manually in Ubuntu. The Codex sandbox cannot access WSL, and dependency installation and Solidity compiler retrieval require network access. The copy uses the manifest to preserve the source file bytes. Linux gets fresh dependencies. `requirements.txt` specifies version ranges, so the pip install report and resolved versions are recorded with the test evidence.

```bash
set -euo pipefail
source_repo='/mnt/d/project copy/ChainForensics'
workspace="$HOME/chainforensics-v1-baseline"
mkdir "$workspace"
mkdir "$workspace/baseline" "$workspace/hardhat-tests" "$workspace/.npm-linux"
cd "$source_repo"
while IFS= read -r row; do
    cp --parents -- "${row:66}" "$workspace/"
done < baseline/manifest.sha256
cp -- baseline/manifest.sha256 "$workspace/baseline/"
cd "$workspace"
sha256sum --quiet --check baseline/manifest.sha256

# Stage npm metadata separately. Only the Windows-only root requirement is
# removed. Its transitive entry stays optional, as declared by EDR.
node <<'JS'
const fs = require('node:fs');
const windows = '@nomicfoundation/edr-win32-x64-msvc';
const linux = '@nomicfoundation/edr-linux-x64-gnu';
const manifest = require('./package.json');
const lock = require('./package-lock.json');
const edr = lock.packages['node_modules/@nomicfoundation/edr'];
if (process.platform !== 'linux' || process.arch !== 'x64' ||
    manifest.dependencies[windows] !== edr.optionalDependencies[windows] ||
    lock.packages[`node_modules/${linux}`].version !== edr.optionalDependencies[linux]) {
    throw new Error('Unexpected platform or frozen EDR dependency tree');
}
delete manifest.dependencies[windows];
delete lock.packages[''].dependencies[windows];
lock.packages[`node_modules/${windows}`].optional = true;
lock.dependencies[windows].optional = true;
fs.writeFileSync('.npm-linux/package.json', JSON.stringify(manifest, null, 2) + '\n');
fs.writeFileSync('.npm-linux/package-lock.json', JSON.stringify(lock, null, 2) + '\n');
JS
npm --prefix .npm-linux ci --ignore-scripts --no-audit --no-fund
mv -- .npm-linux/node_modules ./node_modules
node -e "require('@nomicfoundation/edr-linux-x64-gnu'); console.log('Linux EDR loaded')"
./node_modules/.bin/hardhat --version

python3 -m venv .venv
.venv/bin/python -m pip install --report baseline/linux-pip-install.json -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python -m pip freeze > baseline/linux-pip-freeze.txt

export DOTENV_CONFIG_PATH=/dev/null HARDHAT_DISABLE_TELEMETRY=true
./node_modules/.bin/hardhat --no-typechain compile
sha256sum --quiet --check baseline/manifest.sha256
./node_modules/.bin/hardhat node --hostname 127.0.0.1
```

Leave the local node running. In a second Ubuntu shell, run the existing contract suite and the full Python suite. Use account #0 from the local node and the address printed by deployment.

```bash
cd "$HOME/chainforensics-v1-baseline" || exit 1
export DOTENV_CONFIG_PATH=/dev/null HARDHAT_DISABLE_TELEMETRY=true
./node_modules/.bin/hardhat test --no-compile 2>&1 | tee baseline/hardhat-linux.log
hardhat_exit=${PIPESTATUS[0]}
printf 'Hardhat exit code = %s\n' "$hardhat_exit" | tee -a baseline/hardhat-linux.log

./node_modules/.bin/hardhat run scripts/deploy.js --network localhost --no-compile || exit 1
export PYTHON_DOTENV_DISABLED=1 CHAINFORENSIS_RPC_URL=http://127.0.0.1:8545
read -rsp 'Local Hardhat account #0 private key: ' CHAINFORENSIS_PRIVATE_KEY; printf '\n'
read -rp 'Deployed local ForensicLedger address: ' CHAINFORENSIS_CONTRACT_ADDRESS
export CHAINFORENSIS_PRIVATE_KEY CHAINFORENSIS_CONTRACT_ADDRESS
export CHAINFORENSIS_DATABASE_URL="sqlite:///$PWD/baseline/test-v1.db"
export CHAINFORENSIS_API_KEY=test-api-key-for-ci RECOVERY_ENGINE=rule_based
export COVERAGE_FILE="$PWD/baseline/.coverage-linux"
.venv/bin/python -m pytest tests/ --cov=chainforensics --cov-report=term-missing \
    --cov-report=json:baseline/python-coverage.json --cov-fail-under=80 -v 2>&1 |
    tee baseline/pytest-linux.log
pytest_exit=${PIPESTATUS[0]}
printf 'Pytest exit code = %s\n' "$pytest_exit" | tee -a baseline/pytest-linux.log
sha256sum --quiet --check baseline/manifest.sha256
tail -n 12 baseline/hardhat-linux.log
tail -n 16 baseline/pytest-linux.log
```

Share the two summaries. If coverage was produced, copy `python-coverage.json` and `linux-pip-freeze.txt` from the WSL workspace's `baseline/` directory into this repository's `baseline/` directory for the Slice 1 record.
