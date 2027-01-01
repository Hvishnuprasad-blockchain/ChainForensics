#!/usr/bin/env bash
# Produce local regression and redacted security receipts for the committed candidate.
set -euo pipefail

test "$#" -eq 1
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
receipts="$(realpath -m -- "$1")"
scanner="${CF_V3_GITLEAKS:?Set the existing qualified Gitleaks executable}"
contract="${CF_V2_CONTRACT_WORKSPACE:?Set the existing qualified V2 contract workspace}"
mkdir -p -- "$receipts"
git rev-parse HEAD > "$receipts/commit.txt"
mapfile -t protected < <(git show HEAD:baseline/v1-revised.sha256 | cut -c67-)
test "${#protected[@]}" -eq 107

preflight() {
    test "$(git rev-parse 'v2-V2-approved^{commit}')" = 731253ea2d434384ecd7d80eabfdd128da191ee1 || return
    test "$(git rev-parse 'v1-frozen^{commit}')" = 2e98ef9269c0ff17b063709c7c46073649060eb7 || return
    test "$(node --version)" = v22.22.1 || return
    node scripts_v2/zod_compat/apply.cjs "$(dirname -- "$(realpath -- "$contract/node_modules")")" --check || return
    git -c core.safecrlf=false diff --exit-code v2-V1-approved -- \
        baseline/manifest.sha256 baseline/v1-revised.sha256 "${protected[@]}"
}

before=0
preflight > "$receipts/protected-before.log" 2>&1 || before=$?
if (( before != 0 )); then
    printf 'protected_before=%s\n' "$before" > "$receipts/exit-codes.txt"
    exit "$before"
fi

regression=0
bash scripts_v2/qualify_v2_gate.sh "$receipts/cumulative" > "$receipts/cumulative.log" 2>&1 || regression=$?
history=0
tree=0
scan="$(mktemp -d /tmp/cf-v3-committed-tree.XXXXXX)"
git -c core.autocrlf=false archive HEAD | tar -x -C "$scan"
bash scripts_v2/scan_secrets.sh "$scanner" git "$root" "$receipts/history" || history=$?
bash scripts_v2/scan_secrets.sh "$scanner" dir "$scan" "$receipts/tree" || tree=$?
after=0
preflight > "$receipts/protected-after.log" 2>&1 || after=$?
printf 'protected_before=%s\nregression=%s\nhistory=%s\ntree=%s\nprotected_after=%s\n' \
    "$before" "$regression" "$history" "$tree" "$after" | tee "$receipts/exit-codes.txt"
tail -20 "$receipts/cumulative.log"
(( regression == 0 && history == 0 && tree == 0 && after == 0 ))
