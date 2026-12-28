#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
test ! -e node_modules
npm --prefix dependencies_v2/npm ci --ignore-scripts --no-audit --no-fund
node scripts_v2/zod_compat/apply.cjs dependencies_v2/npm
mv -T -- dependencies_v2/npm/node_modules node_modules
