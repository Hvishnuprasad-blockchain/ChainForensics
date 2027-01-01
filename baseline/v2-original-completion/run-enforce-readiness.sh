#!/usr/bin/env bash
set -euo pipefail
set -C

out=${1:?Pass a new receipt directory}
mkdir "$out"
out=$(realpath "$out")
hook=$(mktemp -d /tmp/cf-v9-remediation.XXXXXX)
cp scripts_v2/v9_anchor_node_timing.cjs "$hook/"
git rev-parse HEAD > "$out/candidate.txt"
exec > "$out/raw.log" 2>&1
status=0
systemd-run --user --wait --pipe --collect --same-dir \
    -p CPUQuota=200% -p MemoryMax=4294967296 -p MemorySwapMax=0 -p RuntimeMaxSec=360 \
    --setenv=CF_V2_CONTRACT_WORKSPACE=/dev/shm/cf-original-nft \
    --setenv="CF_V9_ORIGINAL_DIAGNOSTIC=$out" --setenv=CF_V9_DIAGNOSTIC_ENFORCE=1 \
    --setenv="CF_V9_NODE_TRACE=$out/node-timing.jsonl" \
    --setenv="NODE_OPTIONS=--require=$hook/v9_anchor_node_timing.cjs" \
    /usr/bin/taskset -c 0,1 "$HOME/chainforensics-v1-baseline/.venv/bin/python" \
    -m pytest -q -s -p no:cacheprovider baseline/v2-original-completion/trace_matched_boundaries.py || status=$?
printf '%s\n' "$status" > "$out/exit.txt"
exit "$status"
