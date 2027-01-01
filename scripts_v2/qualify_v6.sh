#!/usr/bin/env bash
# Qualify the committed V6 candidate with the existing audited WSL tools.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
phase=${1:?Pass focused, hardhat, cumulative, audits, submit or hosted}
head=$(git rev-parse HEAD)
out="$PWD/baseline/v6-qualification/$head/$phase"
mkdir -p "$out"
printf '%s\n' "$head" > "$out/commit.txt"
trap 'printf "%s\n" "$?" > "$out/phase-status.txt"' EXIT
python=${CF_V2_PYTHON:-$HOME/chainforensics-v1-baseline/.venv/bin/python}
export PYTHONPATH=${PYTHONPATH:-/tmp/cf-v2-slice1.zLXTZj/test-dependencies}
export CF_V2_CONTRACT_WORKSPACE=${CF_V2_CONTRACT_WORKSPACE:-/tmp/cf-v2-ledger.SsVvqu}
export CF_V3_GITLEAKS=${CF_V3_GITLEAKS:-$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks}
branch=v6-wallet-monitoring
test "$(node --version)" = v22.22.1
git -c core.safecrlf=false diff --quiet HEAD

case "$phase" in
  focused)
    stage=$(mktemp -d /tmp/cf-v6-focused.XXXXXX)
    export CHAINFORENSIS_DATABASE_URL="sqlite:///$stage/disposable.sqlite3"
    export COVERAGE_FILE="$stage/.coverage"
    "$python" -m scripts_v2.generate_coverage_matrix --check > "$out/coverage-matrix.log"
    "$python" -m pytest -q -p no:cacheprovider tests_v2/test_wallet_watcher.py integration_v2/test_wallet_local.py \
      tests_v2/test_flags.py tests_v2/test_security_event.py tests_v2/test_hashing_rule.py tests_v2/test_gateway_sql.py \
      --cov=cf_v2.wallet_watcher --cov=cf_v2.wallet_detectors --cov-fail-under=85 --cov-report=term \
      --cov-report="json:$out/coverage.json" > "$out/focused.log" 2>&1
    tail -n 20 "$out/focused.log"
    ;;
  hardhat)
    CF_V2_PYTHON="$python" CF_V2_NODE_MODULES="$CF_V2_CONTRACT_WORKSPACE/node_modules" \
      bash scripts_v2/qualify_v2_contract.sh "$out"
    ;;
  cumulative)
    bash scripts_v2/qualify_v3_local.sh "$out" > "$out/qualification.log" 2>&1
    cat "$out/exit-codes.txt"
    ;;
  audits)
    bash scripts_v2/qualify_v5_local.sh "$out" audits
    cat "$out/audit-exit-codes.txt"
    ;;
  submit)
    for required in focused hardhat cumulative audits; do
      test "$(cat "$out/../$required/commit.txt")" = "$head"
      test "$(cat "$out/../$required/phase-status.txt")" = 0
    done
    git ls-remote --exit-code origin refs/tags/v1-frozen > "$out/frozen-ref.txt"
    test "$(cut -f1 "$out/frozen-ref.txt")" = 2e98ef9269c0ff17b063709c7c46073649060eb7
    git -c credential.helper= -c 'credential.helper=!gh auth git-credential' \
      push origin "$head:refs/heads/$branch" > "$out/push.log" 2>&1
    if ! gh pr view "$branch" --json number,headRefOid,url > "$out/pr.json" 2> "$out/pr-view.log"; then
      body=$(mktemp /tmp/cf-v6-pr.XXXXXX)
      printf '%s\n' 'Adds confirmation-pinned, read-only wallet and ledger monitoring with a durable checkpoint and forensic corrections.' > "$body"
      gh pr create --base main --head "$branch" --title 'Sprint V6 wallet and ledger monitoring' \
        --body-file "$body" > "$out/pr-create.log"
      gh pr view "$branch" --json number,headRefOid,url > "$out/pr.json"
    fi
    gh pr view "$branch" --json headRefOid --jq .headRefOid | cmp - "$out/commit.txt"
    cat "$out/pr.json"
    ;;
  hosted)
    gh pr view "$branch" --json headRefOid,statusCheckRollup,url > "$out/check-rollup.json"
    node - "$head" "$out/check-rollup.json" <<'JS' | tee "$out/verification.log"
const fs = require('node:fs');
const [head, path] = process.argv.slice(2);
const receipt = JSON.parse(fs.readFileSync(path, 'utf8'));
if (receipt.headRefOid !== head) throw new Error('Hosted PR head differs from this commit');
const required = ['Lint (flake8)', 'regression', 'coverage-and-dependencies', 'Smart Contract Tests (Hardhat)',
  'security', 'Full Test Suite + Coverage', 'integrity'];
for (const name of required) {
  const check = receipt.statusCheckRollup.find(item => item.name === name);
  console.log(`${name} ${check?.status ?? 'MISSING'} ${check?.conclusion || 'PENDING'}`);
  if (check?.status !== 'COMPLETED' || check.conclusion !== 'SUCCESS') process.exitCode = 1;
}
JS
    ;;
  *) exit 2 ;;
esac
