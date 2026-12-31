#!/usr/bin/env bash
# Offline qualification wrapper around the approved cumulative and secret-scan tools.
set -euo pipefail

mode=${1:?Pass cumulative, security, recheck-v2 or supplemental}
candidate=${2:?Pass the exact committed candidate}
if [[ "$mode" == recheck-v2 || "$mode" == supplemental || "$mode" == supplemental-recheck ]]; then
    git -c core.safecrlf=false diff --quiet HEAD -- . ':(exclude)docs_v2/PROGRESS.md' \
        ':(exclude)REPO_MAP.md' ':(exclude)docs_v2/V8_DATASET_DECISION.md' ':(exclude)docs_v2/V8_GATE_REPORT.md' \
        ':(exclude)baseline/v8-final/**'
else
    git diff --quiet HEAD
fi
test "$(git rev-parse HEAD)" = "$candidate"
test "$(node --version)" = v22.22.1
repo=$PWD
receipt="$repo/baseline/v8-final/$candidate/$mode"
if [[ "$mode" == recheck-v2 ]]; then
    lane=${3:?Pass original or corrected}
    [[ "$lane" == original || "$lane" == corrected ]]
    mkdir -p "$receipt"
    receipt="$receipt/$lane"
    mkdir "$receipt"
elif [[ "$mode" == supplemental || "$mode" == supplemental-recheck ]]; then
    for lane in original corrected; do
        test -f "$repo/baseline/v8-final/$candidate/recheck-v2/$lane/$lane-exit.txt"
    done
    mkdir "$receipt"
else
    mkdir -p "$receipt"
fi
printf '%s\n' "$candidate" > "$receipt/commit.txt"
stage=$(mktemp -d /var/tmp/cf-v8-gate.XXXXXX)
export TMPDIR="$stage"
python="$HOME/chainforensics-v1-baseline/.venv/bin/python"
export PYTHONPATH=/tmp/cf-v2-slice1.zLXTZj/test-dependencies
export HARDHAT_DISABLE_TELEMETRY=true
export PYTHONDONTWRITEBYTECODE=1
export HYPOTHESIS_STORAGE_DIRECTORY="$stage/hypothesis"
printf '%s\n' "$stage" > "$receipt/workspace.txt"

if [[ "$mode" == "cumulative" ]]; then
    qualified="$HOME/chainforensics-v1-final.JnelNh"
    contracts="$stage/contracts"
    mkdir -p "$contracts"
    cp "$repo/hardhat.v2.config.js" "$repo/package.json" "$contracts/"
    cp -a "$repo/artifacts_v2" "$contracts/"
    ln -s "$(realpath /tmp/cf-v2-ledger.SsVvqu/node_modules)" "$contracts/node_modules"
    test -f "$contracts/artifacts_v2/contracts_v2/RecoveryRegistryV2.sol/RecoveryRegistryV2.json"
    result=0
    : > "$receipt/exit-codes.txt"
    for lane in original corrected; do
        mkdir "$stage/$lane"
        git -c core.autocrlf=false archive "$candidate" | tar -x -C "$stage/$lane"
        node "$repo/scripts_v2/prepare_ci.cjs" "$stage/$lane" "$lane" > "$receipt/prepare-$lane.log"
        ln -s "$(realpath "$qualified/node_modules")" "$stage/$lane/node_modules"
        ln -s "$(realpath "$qualified/artifacts")" "$stage/$lane/artifacts"
        code=0
        (
            cd "$stage/$lane"
            "$python" scripts_v2/run_all.py --baseline "$lane" --v2-contract-workspace "$contracts" --logs "$receipt/$lane"
        ) > "$receipt/$lane-summary.md" 2>&1 || code=$?
        printf '%s=%s\n' "$lane" "$code" >> "$receipt/exit-codes.txt"
        tail -12 "$receipt/$lane-summary.md"
        (( code == 0 )) || result=1
    done
    exit "$result"
fi

if [[ "$mode" == "security" ]]; then
    scanner="$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks"
    mkdir "$stage/tree"
    git -c core.autocrlf=false archive "$candidate" | tar -x -C "$stage/tree"
    history=0
    tree=0
    bash "$repo/scripts_v2/scan_secrets.sh" "$scanner" git "$repo" "$receipt/history" || history=$?
    bash "$repo/scripts_v2/scan_secrets.sh" "$scanner" dir "$stage/tree" "$receipt/tree" || tree=$?
    printf 'history=%s\ntree=%s\n' "$history" "$tree" > "$receipt/exit-codes.txt"
    (( history == 0 && tree == 0 ))
    exit
fi

if [[ "$mode" == "recheck-v2" ]]; then
    lane=${3:?Pass original or corrected}
    [[ "$lane" == original || "$lane" == corrected ]]
    previous=$(cat "$repo/baseline/v8-final/$candidate/cumulative/workspace.txt")
    [[ "$previous" == /var/tmp/cf-v8-gate.* ]]
    cd "$previous/$lane"
    export CF_TEST_BASELINE="$lane" CF_V2_CONTRACT_WORKSPACE="$previous/contracts"
    export COVERAGE_FILE="$stage/recheck-$lane.coverage"
    "$python" -m tests_v2.integrity > "$receipt/$lane-manifest-before.log"
    code=0
    "$python" - "$receipt" "$lane" <<'PY' || code=$?
import os
import sys
from pathlib import Path
from scripts_v2 import run_all

receipt, lane = Path(sys.argv[1]), sys.argv[2]
env = run_all.clean_environment()
suites = ("tests_v2", "tests_v1_revision", "integration_v2") if lane == "corrected" else ("tests_v2", "integration_v2")
result = run_all.Result("All v2 suites")
run_all.run(result, (*run_all.PYTHON, "pytest", *suites, "-vv", "-ra", "--durations=20", "--cov=cf_v2", "--cov-fail-under=85",
                     f"--cov-report=json:{receipt / (lane + '-coverage.json')}", "--cov-report=term"),
            receipt / (lane + "-pytest-v2.log"), env, timeout=run_all.INTEGRATION_TIMEOUT)
run_all.print_summary([result])
raise SystemExit(result.exit_code or 0)
PY
    "$python" -m tests_v2.integrity > "$receipt/$lane-manifest-after.log"
    printf '%s\n' "$code" > "$receipt/$lane-exit.txt"
    exit "$code"
fi

if [[ "$mode" == supplemental || "$mode" == supplemental-recheck ]]; then
    previous=$(cat "$repo/baseline/v8-final/$candidate/cumulative/workspace.txt")
    [[ "$previous" == /var/tmp/cf-v8-gate.* ]]
    cd "$previous/corrected"
    export CF_V2_CONTRACT_WORKSPACE="$previous/contracts" CF_V8_BOUNDARY_RECEIPTS="$receipt"
    export PYTHONPATH="$PWD:$PYTHONPATH"
    code=0
    "$python" -m pytest -c pytest.ini -vv -o cache_dir="$stage/pytest-cache" \
        "$repo/baseline/v8-final/test_host_enrollment_scope.py" \
        "$repo/baseline/v8-final/local_boundary_matrix.py" > "$receipt/pytest.log" 2>&1 || code=$?
    printf '%s\n' "$code" > "$receipt/exit.txt"
    tail -10 "$receipt/pytest.log"
    exit "$code"
fi

printf 'Unknown qualification mode\n' >&2
exit 2
