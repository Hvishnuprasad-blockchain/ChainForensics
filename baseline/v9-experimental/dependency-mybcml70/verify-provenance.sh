#!/bin/bash
set -euo pipefail
set -C
root='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
work="$(cat "$out/workspace.txt")"
exec >"$out/install-verified.log" 2>&1
date -Ins
trap 'status=$?; printf "finished=%s exit=%s\n" "$(date -Ins)" "$status"' EXIT
cd "$root"
node - "$work" <<'JS'
const fs=require('node:fs'), crypto=require('node:crypto'), assert=require('node:assert/strict');
const work=process.argv[2];
const provenance='scripts_v2/zod_compat/provenance.json';
const spec=JSON.parse(fs.readFileSync(provenance));
const hash=path=>crypto.createHash('sha256').update(fs.readFileSync(path)).digest('hex');
const lock=require(work+'/package-lock.json');
const helper=lock.packages[spec.helper.split('/dist/')[0]];
assert.equal(helper.version,spec.packageVersion);
assert.equal(helper.resolved,spec.resolved);
assert.equal(helper.integrity,spec.packageIntegrity);
assert.equal(hash(work+'/'+spec.helper),spec.beforeSha256);
const digest=hash(work+'/package-lock.json');
const original=fs.readFileSync(provenance,'utf8');
assert.equal(original.split(spec.lockSha256).length,2);
fs.writeFileSync(provenance,original.replace(spec.lockSha256,digest));
console.log('Existing helper byte pin verified. Successor lock SHA-256',digest);
JS
cp "$work"/package{,-lock}.json dependencies_v2/npm/
node scripts_v2/zod_compat/apply.cjs "$work"
cp "$root"/scripts_v2/zod_compat/check-zod-{runtime,extended}.mjs "$root/scripts_v2/check_npm_transport.cjs" "$work/"
(
 cd "$work"
 ZOD_COMPAT_LOCK_DIR="$work" HARDHAT_DISABLE_TELEMETRY=true node --test check-zod-runtime.mjs check-zod-extended.mjs check_npm_transport.cjs
)
CF_V2_PYTHON=/home/vishnu_prasad/chainforensics-v1-baseline/.venv/bin/python CF_V2_NODE_MODULES="$work/node_modules" bash scripts_v2/qualify_v2_contract.sh "$out/contracts"
cmp dependencies_v2/npm/package-lock.json "$work/package-lock.json"
