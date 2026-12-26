#!/usr/bin/env bash
set -euo pipefail
test "$#" -eq 2 || { test "$#" -eq 3 && test "$3" = --resume; }
repo=$(realpath "$1")
workspace=$(realpath "$2")
resume=${3:-}
test "$repo" != "$workspace"
test -x "$workspace/.venv/bin/python"
test -f "$workspace/artifacts/contracts/ForensicLedger.sol/ForensicLedger.json"
results=$(mktemp -d "$HOME/chainforensics-v0-gate.XXXXXX")
trap 'printf "Gate working evidence: %s\n" "$results" >&2' EXIT

git -C "$repo" rev-parse --verify refs/tags/v1-frozen
cp -R -- "$repo/cf_v2" "$repo/tests_v2" "$repo/scripts_v2" "$workspace/"
cp -- "$repo/baseline/v1-api-golden.json" "$repo/baseline/gitleaks-frozen-review.json" "$workspace/baseline/"
cd "$workspace"
sha256sum --quiet --check baseline/manifest.sha256

evidence="$repo/baseline/v0-gate"
scanner="$results/tools/gitleaks"
if [[ "$resume" == --resume ]]; then
    grep -Fxq 'Gate start = 0' "$evidence/exit-codes.txt"
    grep -Fxq 'pip-audit = 0' "$evidence/exit-codes.txt"
    grep -Fxq 'No known vulnerabilities found' "$evidence/pip-audit.log"
    previous=''
    for candidate in "$HOME"/chainforensics-v0-gate.*; do
        [[ -x "$candidate/tools/gitleaks" && -d "$candidate/start" ]] || continue
        if [[ -z "$previous" || "$candidate" -nt "$previous" ]]; then previous="$candidate"; fi
    done
    if [[ -z "$previous" ]]; then
        printf 'Original gate scanner is unavailable. Run the gate without --resume.\n' >&2
        exit 1
    fi
    scanner="$previous/tools/gitleaks"
    start_exit=0
    audit_exit=0
    evidence="$evidence/recheck"
else
    set +e
    .venv/bin/python scripts_v2/run_all.py --logs "$results/start" | tee "$results/gate-start.md"
    start_exit=${PIPESTATUS[0]}
    set -e
    bash scripts_v2/install_gitleaks.sh "$results/tools"
    python3 -m venv "$results/audit"
    "$results/audit/bin/python" -m pip install pip-audit==2.9.0
fi

scan="$results/scan"
mkdir "$scan"
(
    cd "$repo"
    git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$scan"
    cp --parents -- .github/workflows/v0.yml baseline/ci-editor/launch.json baseline/ci-editor/tasks.json \
        baseline/gitleaks-frozen-review.json demo_profile.env docs_v2/V2_PLAN.md docs_v2/V0_PREFLIGHT.md \
        docs_v2/V0_SECRET_REVIEW.md scripts_v2/gate_wsl.sh scripts_v2/install_gitleaks.sh \
        scripts_v2/local_ledger.cjs scripts_v2/prepare_ci.cjs scripts_v2/review_secret_findings.cjs \
        scripts_v2/run_all.py scripts_v2/scan_secrets.sh scripts_v2/stage_linux_npm.cjs "$scan/"
)

set +e
bash scripts_v2/scan_secrets.sh "$scanner" git "$repo" "$results/gitleaks-history"
history_exit=$?
bash scripts_v2/scan_secrets.sh "$scanner" dir "$scan" "$results/gitleaks-tree"
tree_exit=$?
if [[ "$resume" != --resume ]]; then
    "$results/audit/bin/pip-audit" --strict --disable-pip --no-deps \
        -r "$repo/baseline/linux-pip-freeze.txt" > "$results/pip-audit.log" 2>&1
    audit_exit=$?
fi
set -e

end_exit=blocked
if [[ "$start_exit" -eq 0 && "$history_exit" -eq 0 && "$tree_exit" -eq 0 && "$audit_exit" -eq 0 ]]; then
    set +e
    .venv/bin/python scripts_v2/run_all.py --logs "$results/end" | tee "$results/gate-end.md"
    end_exit=${PIPESTATUS[0]}
    set -e
fi
sha256sum --quiet --check baseline/manifest.sha256
printf 'Gate start = %s\nGitleaks history = %s\nGitleaks tree = %s\npip-audit = %s\nGate end = %s\n' \
    "$start_exit" "$history_exit" "$tree_exit" "$audit_exit" "$end_exit" | tee "$results/exit-codes.txt"

mkdir -p -- "$evidence"
cp -- "$results/exit-codes.txt" "$results/gitleaks-history.log" "$results/gitleaks-tree.log" "$evidence/"
if [[ "$resume" != --resume ]]; then
    cp -R -- "$results/start" "$results/gate-start.md" "$results/pip-audit.log" "$evidence/"
fi
for report in "$results"/gitleaks-*.findings.json "$results"/gitleaks-*.status.txt; do
    if [[ -f "$report" ]]; then
        cp -- "$report" "$evidence/"
    fi
done
if [[ -d "$results/end" ]]; then
    cp -R -- "$results/end" "$results/gate-end.md" "$evidence/"
fi
printf 'V0 gate evidence: %s\n' "$evidence"
[[ "$end_exit" == 0 ]]
