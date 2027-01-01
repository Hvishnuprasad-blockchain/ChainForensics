#!/bin/bash
set -eu
set -C
cd '/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
date -Ins >"$out/started.txt"
node -v
npm -v
status=0
npm --prefix dependencies_v2/npm audit --package-lock-only --audit-level=high --json >"$out/audit-before.json" 2>"$out/audit-before.stderr" || status=$?
printf '%s\n' "$status" >"$out/audit-before.exit"
for package in ws glob minimatch semver serialize-javascript ethers @nomicfoundation/hardhat-toolbox-mocha-ethers @nomicfoundation/hardhat-verify mocha hardhat; do
 npm view "$package" version engines dependencies peerDependencies --json
done >"$out/registry.json-stream" 2>"$out/registry.stderr"
date -Ins >"$out/finished.txt"
