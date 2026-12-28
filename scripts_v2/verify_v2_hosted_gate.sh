#!/usr/bin/env bash
# Owner-run network checks for a fixed Sprint V2 submission commit.
set -euo pipefail

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"
test "$#" -eq 1
head="$(git rev-parse --verify "$1^{commit}")"
branch="v2-forensic-integrity"
audit="${CF_V2_PIP_AUDIT:-$HOME/chainforensics-v0-gate.9ShnPn/audit/bin/pip-audit}"
test -x "$audit"
test "$(node --version)" = v22.22.1
command -v gh >/dev/null
out="$(mktemp -d "$repo/baseline/v2-hosted.XXXXXX")"
printf 'Receipt directory %s\n' "$out"
printf '%s\n' "$head" >"$out/commit.txt"
work="$(mktemp -d /tmp/cf-v2-hosted.XXXXXX)"
git -c core.autocrlf=false archive "$head" | tar -x -C "$work"

run() {
    local name="$1" rc=0
    shift
    "$@" >"$out/$name.log" 2>&1 || rc=$?
    printf '%s=%s\n' "$name" "$rc" >>"$out/exit-codes.txt"
    tail -3 "$out/$name.log"
    return "$rc"
}

result=0
run v1-python-audit "$audit" --strict --disable-pip --no-deps -r "$work/baseline/linux-pip-freeze.txt" || result=1
run v2-runtime-audit "$audit" --strict --disable-pip --no-deps --require-hashes \
    -r "$work/dependencies_v2/requirements-linux.lock" || result=1
run v2-test-audit "$audit" --strict --disable-pip --no-deps --require-hashes \
    -r "$work/dependencies_v2/requirements-test-linux.lock" || result=1
run npm-audit npm --prefix "$work/dependencies_v2/npm" audit --package-lock-only --audit-level=high --json || result=1
if (( result != 0 )); then exit "$result"; fi

run remote-references git ls-remote --exit-code origin refs/tags/v1-frozen
test "$(cut -f1 "$out/remote-references.log")" = 2e98ef9269c0ff17b063709c7c46073649060eb7
run push git push origin "$head:refs/heads/$branch"
if ! pr="$(gh pr view "$branch" --json number --jq .number 2>/dev/null)"; then
    printf '%s\n' 'Qualification for the Sprint V2 forensic ledger and verification work.' >"$work/pr-body.md"
    gh pr create --base main --head "$branch" --title "Sprint V2 forensic integrity" \
        --body-file "$work/pr-body.md" >"$out/pr-url.txt"
    pr="$(gh pr view "$branch" --json number --jq .number)"
fi
printf '%s\n' "$pr" >"$out/pr-number.txt"
run hosted-checks gh pr checks "$pr" --watch || result=1
gh pr view "$pr" --json headRefOid,statusCheckRollup,url >"$out/check-rollup.json"
run check-identity node - "$head" "$out/check-rollup.json" <<'JS' || result=1
const fs = require("node:fs");
const assert = require("node:assert/strict");
const [head, file] = process.argv.slice(2);
const receipt = JSON.parse(fs.readFileSync(file, "utf8"));
assert.equal(receipt.headRefOid, head);
const required = [
    "Lint (flake8)", "regression", "coverage-and-dependencies", "Smart Contract Tests (Hardhat)",
    "security", "Full Test Suite + Coverage", "integrity",
];
for (const name of required) {
    assert(receipt.statusCheckRollup.some((check) =>
        check.name === name && check.status === "COMPLETED" && check.conclusion === "SUCCESS"
    ), "Required check did not succeed: " + name);
}
console.log("All seven required hosted checks passed for " + head);
JS
if (( result != 0 )); then
    while IFS= read -r job; do
        gh run view --job "$job" --log-failed >"$out/job-$job.log" 2>&1 || true
    done < <(node - "$head" "$out/check-rollup.json" <<'JS'
const [head, file] = process.argv.slice(2);
const receipt = JSON.parse(require("node:fs").readFileSync(file, "utf8"));
if (receipt.headRefOid === head) {
    for (const check of receipt.statusCheckRollup) {
        const job = /\/job\/(\d+)$/.exec(check.detailsUrl ?? "");
        if (job && check.conclusion === "FAILURE") console.log(job[1]);
    }
}
JS
    )
fi
exit "$result"
