#!/bin/bash
set -euo pipefail
set -C
root='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
work="$(cat "$out/workspace.txt")"
exec >"$out/affected-gates.log" 2>&1
date -Ins
trap 'status=$?; printf "finished=%s exit=%s\n" "$(date -Ins)" "$status"' EXIT
cd "$root"
cp hardhat.config.js "$work/"
(
 cd "$work"
 DOTENV_CONFIG_PATH=/dev/null ZOD_COMPAT_LOCK_DIR="$work" HARDHAT_DISABLE_TELEMETRY=true node --test check-zod-runtime.mjs check-zod-extended.mjs check_npm_transport.cjs
)
CF_V2_PYTHON=/home/vishnu_prasad/chainforensics-v1-baseline/.venv/bin/python CF_V2_NODE_MODULES="$work/node_modules" bash scripts_v2/qualify_v2_contract.sh "$out/contracts"
cmp dependencies_v2/npm/package-lock.json "$work/package-lock.json"
npm --prefix dependencies_v2/npm audit --package-lock-only --audit-level=high
