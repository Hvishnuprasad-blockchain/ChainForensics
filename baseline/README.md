# Frozen v1 baseline

The `v1-frozen` tag resolves to `2e98ef9269c0ff17b063709c7c46073649060eb7`.

| Suite | Scope | Recorded outcome |
| --- | --- | --- |
| Python with coverage | Existing v1 CI pytest selection and 80% line-coverage threshold | Exit 103. The `.venv` launcher was denied access to its Python 3.14 executable. Collection, test counts, and coverage are unavailable. [Log](pytest.log) |
| Hardhat | Existing Mocha ledger suite using installed dependencies and prebuilt artifacts | Exit 1. Node returned `uv_os_get_passwd` `ENOMEM` during Hardhat startup. Test counts are unavailable. [Log](hardhat.log) |

The initial Python command used the existing CI selection. The full manual run below includes the four RPC-dependent test files that CI excludes.

## Startup diagnosis

- The logs above capture the original sandbox failures. A manual PowerShell session subsequently verified Python 3.14.2, pytest 9.1.1, Node.js 25.6.1, and Windows account lookup.
- In that manual session, Hardhat 3.18.0 returned HHE200 while loading the built-in `node` task. A direct import of the installed Windows EDR native binary returned `ERR_DLOPEN_FAILED` with `An Application Control policy has blocked this file.` Hardhat's plugin error wraps this native-load failure. The full baseline has yet to run, so test counts and coverage remain unavailable.

## Administrator review

| Item | Recorded value |
| --- | --- |
| Installed package | `@nomicfoundation/edr-win32-x64-msvc@0.22.0` for Windows x64, matching Hardhat 3.18.0's locked EDR version |
| Blocked file | `node_modules/@nomicfoundation/edr-win32-x64-msvc/edr.win32-x64-msvc.node` (28,185,088 bytes) |
| Installed file SHA-256 | `e30794aeec5d4d8be687f48b21e0fc30fa16e2e0ee93868a5d7b4a2bbf10fec4` |
| Authenticode status | `NotSigned` |
| Locked npm archive | [Registry tarball recorded in `package-lock.json`](https://registry.npmjs.org/@nomicfoundation/edr-win32-x64-msvc/-/edr-win32-x64-msvc-0.22.0.tgz) |
| Lockfile archive integrity | `sha512-fKqT26zGwnISIYvJcY/yINfyaKMZKLxg2eNpLij752Hl75552ysOo8+SkADd/q5J9DXdFryNJ+CFOXCDKWJ/Ig==` |

The SHA-512 value covers the compressed npm archive. The SHA-256 value covers the installed `.node` file. The sandbox denied access to the npm cache, so a byte-for-byte comparison with the archive member remains pending. For independent verification, compare the trusted archive's SHA-512 digest in Base64 with the lockfile value, then compare the SHA-256 of `package/edr.win32-x64-msvc.node` inside that archive with the installed-file digest above. Resume the baseline after the administrator resolves the policy block.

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
