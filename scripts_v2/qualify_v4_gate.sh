#!/usr/bin/env bash
# Produce exact-commit V4 receipts without reinstalling the qualified tools.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
head=$(git rev-parse HEAD)
phase=${1:?Pass local, cumulative, audits, submit or hosted}
out="$PWD/baseline/v4-qualification/$head/$phase"
mkdir -p "$out"
printf '%s\n' "$head" > "$out/commit.txt"
trap 'printf "%s\n" "$?" > "$out/phase-status.txt"' EXIT
python=${CF_V2_PYTHON:-$HOME/chainforensics-v1-baseline/.venv/bin/python}
branch=v4-security-gateway
test "$(node --version)" = v22.22.1

case "$phase" in
  local)
    export PYTHONPATH=${PYTHONPATH:-/tmp/cf-v2-slice1.zLXTZj/test-dependencies}
    export CF_V2_CONTRACT_WORKSPACE=${CF_V2_CONTRACT_WORKSPACE:-/tmp/cf-v2-ledger.SsVvqu}
    export CF_V3_GITLEAKS=${CF_V3_GITLEAKS:-$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks}
    "$python" -m scripts_v2.generate_coverage_matrix --check > "$out/coverage-matrix.log"
    "$python" -m pytest -q -s tests_v2/test_gateway.py tests_v2/test_gateway_sql.py \
        integration_v2/test_local_ledger.py::test_gateway_denials_reach_the_approved_ledger \
        --cov=cf_v2.gateway --cov-fail-under=85 --cov-report="json:$out/gateway-coverage.json" --cov-report=term \
        > "$out/gateway-tests.log" 2>&1
    "$python" -m scripts_v2.v4_equivalence "$out/equivalence.json" > "$out/equivalence.log" 2>&1
    tail -n 20 "$out/gateway-tests.log"
    ;;
  cumulative)
    export PYTHONPATH=${PYTHONPATH:-/tmp/cf-v2-slice1.zLXTZj/test-dependencies}
    export CF_V2_CONTRACT_WORKSPACE=${CF_V2_CONTRACT_WORKSPACE:-/tmp/cf-v2-ledger.SsVvqu}
    export CF_V3_GITLEAKS=${CF_V3_GITLEAKS:-$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks}
    bash scripts_v2/qualify_v3_local.sh "$out" > "$out/qualification.log" 2>&1
    cat "$out/exit-codes.txt"
    ;;
  audits)
    audit=${CF_V2_PIP_AUDIT:-$HOME/chainforensics-v0-gate.9ShnPn/audit/bin/pip-audit}
    test -x "$audit"
    stage=$(mktemp -d /tmp/cf-v4-audit.XXXXXX)
    git archive "$head" baseline/linux-pip-freeze.txt dependencies_v2 | tar -x -C "$stage"
    failed=0
    : > "$out/exit-codes.txt"
    one() {
      local name=$1 rc=0
      shift
      "$@" > "$out/$name.log" 2>&1 || rc=$?
      printf '%s=%s\n' "$name" "$rc" | tee -a "$out/exit-codes.txt"
      if ((rc)); then failed=1; fi
    }
    one v1-python "$audit" --strict --disable-pip --no-deps -r "$stage/baseline/linux-pip-freeze.txt"
    one v2-runtime "$audit" --strict --disable-pip --no-deps --require-hashes -r "$stage/dependencies_v2/requirements-linux.lock"
    one v2-test "$audit" --strict --disable-pip --no-deps --require-hashes -r "$stage/dependencies_v2/requirements-test-linux.lock"
    one npm npm --prefix "$stage/dependencies_v2/npm" audit --package-lock-only --audit-level=high --json
    exit "$failed"
    ;;
  submit)
    git ls-remote --exit-code origin refs/tags/v1-frozen > "$out/frozen-ref.txt"
    test "$(cut -f1 "$out/frozen-ref.txt")" = 2e98ef9269c0ff17b063709c7c46073649060eb7
    git -c credential.helper= -c 'credential.helper=!gh auth git-credential' \
      push origin "$head:refs/heads/$branch" > "$out/push.log" 2>&1
    if ! gh pr view "$branch" --json number,headRefOid,url > "$out/pr.json" 2> "$out/pr-view.log"; then
      body=$(mktemp /tmp/cf-v4-pr.XXXXXX)
      printf '%s\n' 'Qualifies the approved gateway, V1 pass-through, and authenticated loopback streaming.' > "$body"
      gh pr create --base main --head "$branch" --title 'Sprint V4 hardened API security gateway' \
        --body-file "$body" > "$out/pr-create.log"
      gh pr view "$branch" --json number,headRefOid,url > "$out/pr.json"
    fi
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
