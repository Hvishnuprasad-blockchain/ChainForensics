#!/bin/bash
set -euo pipefail
set -C
root='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
work="$(cat "$out/workspace.txt")"
cd "$work"
node - "$root" <<'JS' >"$out/lock-delta.log"
const root=process.argv[2];
const before=require(root+'/dependencies_v2/npm/package-lock.json').packages;
const after=require(process.cwd()+'/package-lock.json').packages;
for(const p of new Set([...Object.keys(before),...Object.keys(after)])){
 if(before[p]?.version!==after[p]?.version) console.log(p,before[p]?.version??'-','->',after[p]?.version??'-');
}
JS
exec >"$out/install-and-regression.log" 2>&1
date -Ins
trap 'status=$?; printf "finished=%s exit=%s\n" "$(date -Ins)" "$status"' EXIT
npm ci --ignore-scripts --no-audit --no-fund --strict-peer-deps
npm ls --all --json >"$out/installed-tree.json"
node "$root/scripts_v2/zod_compat/apply.cjs" "$work"
cp "$root"/scripts_v2/zod_compat/check-zod-{runtime,extended}.mjs "$root/scripts_v2/check_npm_transport.cjs" .
ZOD_COMPAT_LOCK_DIR="$work" HARDHAT_DISABLE_TELEMETRY=true node --test check-zod-runtime.mjs check-zod-extended.mjs check_npm_transport.cjs
CF_V2_PYTHON=/home/vishnu_prasad/chainforensics-v1-baseline/.venv/bin/python CF_V2_NODE_MODULES="$work/node_modules" bash "$root/scripts_v2/qualify_v2_contract.sh" "$out/contracts"
cmp package-lock.json "$work/package-lock.json"
