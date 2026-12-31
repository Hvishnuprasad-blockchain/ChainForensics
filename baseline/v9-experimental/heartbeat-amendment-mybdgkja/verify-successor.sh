#!/bin/bash
set -euo pipefail
set -C
root='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
cd "$root"
test "$(git rev-parse HEAD)" = a1ab472b17c9a77f51ccfc05c30efbe2a19b32f0
git rev-parse HEAD >"$out/candidate.txt"
printf '%s\n' /dev/shm/cf-v9-pinned-test.q9sOiW/overlay >"$out/cumulative-pythonpath.txt"
date -Ins >"$out/registered.txt"
result=0
bash scripts_v2/qualify_v9.sh "$out" protected-before || exit "$?"
bash scripts_v2/qualify_v9.sh "$out" cumulative || result=$?
bash scripts_v2/qualify_v9.sh "$out" protected-after || exit "$?"
test "$result" = 0
status=0
npm --prefix dependencies_v2/npm audit --package-lock-only --audit-level=high --json >"$out/npm-audit.json" 2>"$out/npm-audit.stderr" || status=$?
printf '%s\n' "$status" >"$out/npm-audit.exit"
date -Ins >"$out/finished.txt"
exit "$status"
