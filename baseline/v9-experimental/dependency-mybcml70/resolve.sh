#!/bin/bash
set -euo pipefail
set -C
cd '/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
scratch="$(mktemp -d /tmp/cf-v9-npm.XXXXXX)"
printf '%s\n' "$scratch" >"$out/workspace.txt"
cp dependencies_v2/npm/package{,-lock}.json "$scratch/"
cd "$scratch"
node - <<'JS'
const fs = require('node:fs');
const manifest = require('./package.json');
Object.assign(manifest.overrides, {
  '@nomicfoundation/hardhat-verify': '3.1.2',
  'ws': '8.23.4',
  'mocha': { 'glob': '15.0.20', 'minimatch': '11.0.31', 'serialize-javascript': '7.1.3' },
  'semver': '7.8.6',
});
fs.writeFileSync('package.json', JSON.stringify(manifest, null, 2) + '\n');
JS
npm install --package-lock-only --ignore-scripts --no-audit --no-fund --strict-peer-deps >"$out/resolve.log" 2>&1
status=0
npm audit --package-lock-only --audit-level=high --json >"$out/audit-targeted.json" 2>"$out/audit-targeted.stderr" || status=$?
printf '%s\n' "$status" >"$out/audit-targeted.exit"
node -e 'const a=require(process.argv[1]); console.log(a.metadata?.vulnerabilities); for (const [k,v] of Object.entries(a.vulnerabilities||{})) console.log(k,v.severity,v.range)' "$out/audit-targeted.json"
exit "$status"
