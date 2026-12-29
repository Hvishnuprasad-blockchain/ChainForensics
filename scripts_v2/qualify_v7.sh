#!/usr/bin/env bash
# Exact-head qualification using the approved local WSL tools.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
phase=${1:?Pass focused, failures, campaign, reuse, cumulative, submit or hosted}
head=$(git rev-parse HEAD)
base="$PWD/baseline/v7-qualification/$head"
out="$base/$phase"
mkdir -p "$out"
printf '%s\n' "$head" > "$out/commit.txt"
trap 'printf "%s\n" "$?" > "$out/phase-status.txt"' EXIT
python=${CF_V2_PYTHON:-$HOME/chainforensics-v1-baseline/.venv/bin/python}
export PYTHONPATH=${PYTHONPATH:-/tmp/cf-v2-slice1.zLXTZj/test-dependencies}
export CF_V2_CONTRACT_WORKSPACE=${CF_V2_CONTRACT_WORKSPACE:-/tmp/cf-v2-ledger.SsVvqu}
export CF_V3_GITLEAKS=${CF_V3_GITLEAKS:-$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks}
branch=v7-correlation-and-health
stage=$(mktemp -d /tmp/cf-v7-qualification.XXXXXX)
export CHAINFORENSIS_DATABASE_URL="sqlite:///$stage/disposable.sqlite3"
export COVERAGE_FILE="$stage/.coverage"
git -c core.safecrlf=false diff --quiet HEAD
test "$(node --version)" = v22.22.1

case "$phase" in
  focused)
    "$python" -m scripts_v2.generate_coverage_matrix --check > "$out/coverage-matrix.log"
    export CF_V7_FAILURE_RECEIPTS="$base/failures"
    mkdir -p "$CF_V7_FAILURE_RECEIPTS"
    printf '%s\n' "$head" > "$CF_V7_FAILURE_RECEIPTS/commit.txt"
    test_status=0
    "$python" -m pytest -q -p no:cacheprovider \
      tests_v2/test_v7_correlation.py tests_v2/test_v7_health.py tests_v2/test_v7_coverage.py \
      tests_v2/test_gateway_sql.py tests_v2/test_hashing_rule.py tests_v2/test_coverage_matrix.py \
      integration_v2/test_v7_local.py \
      --cov=cf_v2.correlation --cov=cf_v2.health --cov-report=term-missing \
      --cov-fail-under=85 --cov-report="json:$out/coverage.json" > "$out/tests.log" 2>&1 || test_status=$?
    measurement_status=0
    "$python" -m scripts_v2.v7_health_summary "$CF_V7_FAILURE_RECEIPTS" > "$CF_V7_FAILURE_RECEIPTS/summary.json" \
      || measurement_status=$?
    printf '%s\n' "$measurement_status" > "$CF_V7_FAILURE_RECEIPTS/phase-status.txt"
    tail -n 20 "$out/tests.log"
    ((test_status == 0 && measurement_status == 0))
    ;;
  failures)
    export CF_V7_FAILURE_RECEIPTS="$out"
    "$python" -m pytest -q -p no:cacheprovider integration_v2/test_v7_local.py > "$out/tests.log" 2>&1
    "$python" -m scripts_v2.v7_health_summary "$out" > "$out/summary.json"
    tail -n 12 "$out/tests.log"
    ;;
  campaign)
    cp baseline/v7-qualification/approved-campaign-manifest/manifest.json "$out/manifest.json"
    export PYTHONPATH="baseline/v5-qualification/local/detector-runtime:$PYTHONPATH"
    "$python" -m scripts_v2.v7_measure campaign "$out" > "$out/run.log" 2>&1
    cat "$out/campaign-summary.json"
    ;;
  reuse)
    previous=14af7bcd0a32f330424f17b16c66b7df2fc5c73d
    prior="baseline/v6-qualification/$previous"
    git -c core.safecrlf=false diff --exit-code "$previous" "$head" -- baseline/linux-pip-freeze.txt \
      dependencies_v2 contracts contracts_v2 test test_v2 hardhat.config.js hardhat.v2.config.js \
      package.json package-lock.json cf_v2/canonical.py cf_v2/flags.py cf_v2/hash_provider.py cf_v2/merkle.py \
      scripts_v2/merkle_vectors.py scripts_v2/qualify_v2_contract.sh scripts_v2/qualify_v5_local.sh scripts_v2/zod_compat \
      > "$out/input-diff.log"
    for proof in audits hardhat; do
      test "$(cat "$prior/$proof/commit.txt")" = "$previous"
      test "$(cat "$prior/$proof/phase-status.txt")" = 0
      cp "$prior/$proof/"*.txt "$out/"
      mv "$out/commit.txt" "$out/$proof-source-commit.txt"
      mv "$out/phase-status.txt" "$out/$proof-source-status.txt"
      mv "$out/receipt-reuse.txt" "$out/$proof-source-inputs.txt"
    done
    printf '%s\n' "$head" > "$out/commit.txt"
    ;;
  cumulative)
    bash scripts_v2/qualify_v3_local.sh "$out" > "$out/qualification.log" 2>&1
    cat "$out/exit-codes.txt"
    ;;
  submit)
    for gate in focused failures campaign reuse cumulative; do
      test "$(cat "$base/$gate/commit.txt")" = "$head"
      test "$(cat "$base/$gate/phase-status.txt")" = 0
    done
    git ls-remote --exit-code origin refs/tags/v1-frozen > "$out/frozen-ref.txt"
    test "$(cut -f1 "$out/frozen-ref.txt")" = 2e98ef9269c0ff17b063709c7c46073649060eb7
    git -c credential.helper= -c 'credential.helper=!gh auth git-credential' \
      push origin "$head:refs/heads/$branch" > "$out/push.log" 2>&1
    if ! gh pr view "$branch" --json number,headRefOid,url > "$out/pr.json" 2> "$out/pr-view.log"; then
      body=$(mktemp /tmp/cf-v7-pr.XXXXXX)
      printf '%s\n' 'Adds evidence-based campaign correlation, independent monitoring health alerts, and authenticated security coverage.' > "$body"
      gh pr create --base main --head "$branch" --title 'Sprint V7 campaign correlation and monitoring health' \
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
