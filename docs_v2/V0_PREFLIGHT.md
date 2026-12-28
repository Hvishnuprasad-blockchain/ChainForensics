# V0 Codex preflight

The Windows sandbox can verify all 107 protected checksums, the frozen Git diff, and the isolated CI reconstruction. The Python and Hardhat startup attempts inside this sandbox are recorded in [the baseline evidence](../baseline/README.md). The sandbox cannot create a WSL instance (`Wsl/Service/CreateInstance/E_ACCESSDENIED`). The successful WSL runs use Windows Smart App Control as configured and fresh Linux dependencies.

## Network and administrator commands

Run the Linux setup commands only when provisioning a new isolated runner. The existing WSL gate reuses the installed Linux runtime, dependencies, and compiler artifacts. CI uses the same locked npm projection and pins the Python install to the verified baseline freeze.

```bash
node scripts_v2/stage_linux_npm.cjs
npm --prefix .npm-linux ci --ignore-scripts --no-audit --no-fund
mv .npm-linux/node_modules ./node_modules
python3 -m venv .venv
.venv/bin/python -m pip install -r baseline/linux-pip-freeze.txt
DOTENV_CONFIG_PATH=/dev/null HARDHAT_DISABLE_TELEMETRY=true ./node_modules/.bin/hardhat --no-typechain compile
bash scripts_v2/install_gitleaks.sh "$HOME/chainforensics-gitleaks-v0"
python3 -m venv "$HOME/chainforensics-pip-audit-v0"
"$HOME/chainforensics-pip-audit-v0/bin/python" -m pip install pip-audit==2.9.0
"$HOME/chainforensics-pip-audit-v0/bin/pip-audit" --strict --disable-pip --no-deps -r baseline/linux-pip-freeze.txt
```

The compile step may retrieve the locked build's Solidity compiler. Gitleaks setup downloads the pinned release and validates its archive checksum. `pip-audit` queries the advisory service. Repository checkout and artifact upload are network operations performed by GitHub Actions. The Hardhat node, deployment, and pytest network calls in V0 use loopback.

The following manual service probes are for their later sprint checkpoints. Use credentials from the authorized local environment.

```powershell
# Sepolia JSON-RPC chain identity
Invoke-RestMethod -Method Post -Uri $env:SEPOLIA_RPC_URL -ContentType 'application/json' -Body '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' | Select-Object -ExpandProperty result
# Telegram bot identity
(Invoke-RestMethod -Uri "https://api.telegram.org/bot$($env:TELEGRAM_BOT_TOKEN)/getMe").ok
# Groq API access
(Invoke-RestMethod -Uri 'https://api.groq.com/openai/v1/models' -Headers @{Authorization = "Bearer $($env:GROQ_API_KEY)"}).object
# In elevated PowerShell, export the local firewall policy before a later approved firewall sprint
netsh advfirewall export (Join-Path $env:TEMP 'chainforensics-v2-firewall.wfw')
```

V0 does not require the external service probes or an elevated firewall command. Run its required manual checks in the existing Ubuntu WSL shell:

```bash
repo='/mnt/d/project copy/ChainForensics'
workspace="$HOME/chainforensics-v1-baseline"
bash "$repo/scripts_v2/gate_wsl.sh" "$repo" "$workspace"
```

The runner writes cumulative, coverage, secret scan, and audit evidence to `baseline/v0-gate/`. Gate end runs after gate start and both security checks pass.

When gate start and pip-audit have already passed, `--resume` reuses that evidence and the installed scanner. It scans Git history and a fresh tracked and pending Slice 3 tree, then runs gate end if both checks pass. The new evidence goes to `baseline/v0-gate/recheck/`.

```bash
repo='/mnt/d/project copy/ChainForensics'
workspace="$HOME/chainforensics-v1-baseline"
bash "$repo/scripts_v2/gate_wsl.sh" "$repo" "$workspace" --resume
```
