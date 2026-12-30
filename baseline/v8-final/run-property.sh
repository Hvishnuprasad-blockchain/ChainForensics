#!/usr/bin/env bash
# One approved five-minute budget per fixed seed, with independent test stores.
set -euo pipefail
candidate=${1:?Pass the exact committed candidate}
run=${2:-property}
[[ "$run" =~ ^property(-[a-zA-Z0-9]+)*$ ]]
test "$(git rev-parse HEAD)" = "$candidate"
git diff --quiet HEAD
root="$PWD/baseline/v8-final/$candidate/$run"
mkdir "$root"
started=$(date +%s%3N)
printf '%s\n' "$candidate" > "$root/commit.txt"
export root candidate
export TMPDIR=/var/tmp
export PYTHONPATH=/tmp/cf-v2-slice1.zLXTZj/test-dependencies
export PYTHONDONTWRITEBYTECODE=1

run_seed() {
    local seed=$1 dir="$root/$1" code=0
    mkdir -p "$dir"
    printf '%s\n' "$candidate" > "$dir/commit.txt"
    timeout 300s "$HOME/chainforensics-v1-baseline/.venv/bin/python" -m scripts_v2.v8_stateful \
        "$seed" "$dir/seed.json" > "$dir/seed.log" 2>&1 || code=$?
    printf '%s\n' "$code" > "$dir/exit.txt"
    tail -5 "$dir/seed.log"
    return "$code"
}
export -f run_seed

result=0
seq 8101 8116 | xargs -n1 -P3 bash -c 'run_seed "$1"' seed || result=$?
printf '%s\n' "$result" > "$root/exit.txt"
printf '{"source":"launcher UTC clock","start_epoch_ms":%s,"end_epoch_ms":%s}\n' \
    "$started" "$(date +%s%3N)" > "$root/budget-clock.json"
exit "$result"
