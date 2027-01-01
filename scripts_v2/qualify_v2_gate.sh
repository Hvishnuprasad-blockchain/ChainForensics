#!/usr/bin/env bash
# Run one final cumulative phase without network access or dependency installations.
set -euo pipefail

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"
test "$#" -eq 1
receipts="$(realpath -m -- "$1")"
mkdir -p -- "$receipts"
test "$(node --version)" = v22.22.1
head="$(git rev-parse HEAD)"
printf '%s\n' "$head" >"$receipts/commit.txt"
test "$(git rev-parse 'v2-V1-approved^{commit}')" = 5f8f6d823853367e991188f799914f2d477bd0b6
git -c core.safecrlf=false diff --quiet v2-V1-approved -- baseline/manifest.sha256 baseline/v1-revised.sha256

python="${CF_V2_PYTHON:-$HOME/chainforensics-v1-baseline/.venv/bin/python}"
qualified="${CF_V2_QUALIFIED_WORKSPACE:-$HOME/chainforensics-v1-final.JnelNh}"
contract="${CF_V2_CONTRACT_WORKSPACE:?Set it to the compiled Slice 3 workspace}"
test -x "$python"
test -f "$qualified/artifacts/contracts/ForensicLedger.sol/ForensicLedger.json"
test -f "$contract/artifacts_v2/contracts_v2/ForensicLedgerV2.sol/ForensicLedgerV2.json"
"$python" -c 'import hypothesis, web3'
work="$(mktemp -d /tmp/cf-v2-gate.XXXXXX)"

result=0
for lane in original corrected; do
    mkdir "$work/$lane"
    git -c core.autocrlf=false archive "$head" | tar -x -C "$work/$lane"
    node scripts_v2/prepare_ci.cjs "$work/$lane" "$lane" >"$receipts/prepare-$lane.log" 2>&1
    ln -s "$(realpath "$qualified/node_modules")" "$work/$lane/node_modules"
    ln -s "$(realpath "$qualified/artifacts")" "$work/$lane/artifacts"
    rc=0
    (
        cd "$work/$lane"
        export HYPOTHESIS_STORAGE_DIRECTORY="$work/$lane/hypothesis"
        "$python" scripts_v2/run_all.py --baseline "$lane" --v2-contract-workspace "$contract" \
            --logs "$receipts/$lane"
    ) >"$receipts/$lane-summary.md" 2>&1 || rc=$?
    printf '%s=%s\n' "$lane" "$rc" >>"$receipts/exit-codes.txt"
    tail -20 "$receipts/$lane-summary.md"
    if (( rc != 0 )); then result=1; fi
done
exit "$result"
