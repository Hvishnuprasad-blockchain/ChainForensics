#!/usr/bin/env bash
set -euo pipefail

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"
test "$#" -eq 1
test "$(node --version)" = v22.22.1
receipts="$(realpath -m -- "$1")"
mkdir -p -- "$receipts"
python="${CF_V2_PYTHON:-python}"
modules="$(realpath -- "${CF_V2_NODE_MODULES:-$repo/node_modules}")"
node scripts_v2/zod_compat/apply.cjs "$(dirname "$modules")" --check >"$receipts/toolchain.log"
work="$(mktemp -d /tmp/cf-v2-ledger.XXXXXX)"
printf '%s\n' "$work" >"$receipts/workspace.txt"
trap 'rc=$?; printf "contract-qualification=%s\n" "$rc" >"$receipts/exit-codes.txt"' EXIT
cp package.json hardhat.v2.config.js "$work/"
cp -r contracts_v2 test_v2 "$work/"
ln -s "$modules" "$work/node_modules"
"$python" -m scripts_v2.merkle_vectors >"$work/merkle-vectors.json"

export HARDHAT_DISABLE_TELEMETRY=true
export CF_V2_MERKLE_VECTORS="$work/merkle-vectors.json"
export CF_V2_GAS_JSON="$receipts/gas.json"
cd "$work"
./node_modules/.bin/hardhat --config hardhat.v2.config.js --no-typechain compile \
    >"$receipts/compile.log" 2>&1 || { tail -20 "$receipts/compile.log"; exit 1; }
./node_modules/.bin/hardhat --config hardhat.v2.config.js --no-typechain test mocha \
    >"$receipts/hardhat.log" 2>&1 || { tail -20 "$receipts/hardhat.log"; exit 1; }
tail -20 "$receipts/hardhat.log"
