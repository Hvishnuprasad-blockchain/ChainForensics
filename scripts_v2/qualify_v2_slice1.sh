#!/usr/bin/env bash
set -euo pipefail

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"
python="${CF_V2_PYTHON:-$HOME/chainforensics-v1-baseline/.venv/bin/python}"
audit="${CF_V2_PIP_AUDIT:-$HOME/chainforensics-v0-gate.9ShnPn/audit/bin/pip-audit}"
lock="$repo/dependencies_v2/requirements-test-linux.lock"
mode="${1:-}"
if [[ "$#" != 1 || ( "$mode" != --online && "$mode" != --offline ) ]]; then
    echo 'Usage: bash scripts_v2/qualify_v2_slice1.sh --online|--offline' >&2
    exit 2
fi
test -x "$python"
if [[ "$mode" == --online ]]; then
    test -x "$audit"
fi

receipts="$(mktemp -d "$repo/baseline/v2-slice1.XXXXXX")"
scratch="$(mktemp -d /tmp/cf-v2-slice1.XXXXXX)"
printf 'Receipt directory %s\n' "$receipts"
trap 'rc=$?; printf "qualification=%s\n" "$rc" >> "$receipts/exit-codes.txt"' EXIT

run() {
    local name="$1" rc=0
    shift
    "$@" >"$receipts/$name.log" 2>&1 || rc=$?
    printf '%s=%s\n' "$name" "$rc" >>"$receipts/exit-codes.txt"
    tail -20 "$receipts/$name.log"
    return "$rc"
}

preflight() {
    test "$(git rev-parse 'v2-V1-approved^{commit}')" = 5f8f6d823853367e991188f799914f2d477bd0b6 || return
    test "$(git rev-parse v1-frozen)" = 2e98ef9269c0ff17b063709c7c46073649060eb7 || return
    git diff --quiet v2-V1-approved -- baseline/manifest.sha256 baseline/v1-revised.sha256 || return
    git rev-parse HEAD || return
    "$python" --version || return
    node --version || return
    mkdir "$scratch/original" "$scratch/corrected" || return
    local lane manifest
    for lane in original corrected; do
        node scripts_v2/prepare_ci.cjs "$scratch/$lane" "$lane" || return
        manifest="$repo/baseline/manifest.sha256"
        if [[ "$lane" == corrected ]]; then
            manifest="$repo/baseline/v1-revised.sha256"
        fi
        (
            cd "$scratch/$lane"
            sha256sum --quiet --check "$manifest"
        ) || return
        printf 'Verified 107 protected files in the %s lane\n' "$lane"
    done
}

run preflight preflight
export HYPOTHESIS_STORAGE_DIRECTORY="$scratch/hypothesis"
export COVERAGE_FILE="$scratch/.coverage"
tests=(tests_v2/test_v2_integrity.py tests_v2/test_hashing_rule.py tests_v2/test_coverage_matrix.py)
pytest_options=(
    --cov=cf_v2.canonical --cov=cf_v2.hash_provider --cov=cf_v2.hash_chain
    --cov=cf_v2.legacy_sha256 --cov=cf_v2.merkle --cov=cf_v2.verification
    --cov-report=term-missing "--cov-report=json:$receipts/coverage.json" --cov-fail-under=85
    "--junit-xml=$receipts/pytest.xml"
)
if [[ "$mode" == --online ]]; then
    run dependency-install "$python" -m pip install --only-binary=:all: --require-hashes \
        --target "$scratch/test-dependencies" -r "$lock"
    export PYTHONPATH="$scratch/test-dependencies${PYTHONPATH:+:$PYTHONPATH}"
    run dependency-check "$python" -m pip check
fi
if [[ "$mode" == --online ]] || "$python" -c 'import hypothesis' >/dev/null 2>&1; then
    tests+=(tests_v2/test_v2_integrity_properties.py)
    pytest_options+=(--hypothesis-show-statistics)
else
    printf 'hypothesis=unavailable\n' | tee -a "$receipts/exit-codes.txt"
fi

pytest_rc=0
run pytest "$python" -m pytest "${tests[@]}" "${pytest_options[@]}" || pytest_rc=$?
if [[ "$mode" == --offline ]]; then
    printf 'pip-audit=requires-network\n' | tee -a "$receipts/exit-codes.txt"
    if (( pytest_rc != 0 )); then
        exit 1
    fi
    exit 2
fi
audit_rc=0
run pip-audit "$audit" --strict --disable-pip --no-deps --require-hashes -r "$lock" || audit_rc=$?
if (( pytest_rc != 0 || audit_rc != 0 )); then
    exit 1
fi
