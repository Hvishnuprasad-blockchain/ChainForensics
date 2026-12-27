#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
verified="$HOME/chainforensics-v1-baseline"
mkdir -p -- "$repo/baseline/v1-audit"
receipts=$(mktemp -d "$repo/baseline/v1-audit/recheck.XXXXXX")
workspace=$(mktemp -d)
printf 'Receipts: %s\nIsolated test workspace: %s\n' "$receipts" "$workspace"

cp -- "$repo"/dependencies_v2/npm/package{,-lock}.json "$workspace/"
cp -- "$workspace"/package{,-lock}.json "$receipts/"

audit_exit=0
npm --prefix "$workspace" audit --package-lock-only --audit-level=high --json \
    >"$receipts/npm-audit.json" 2>"$receipts/npm-audit.stderr.log" || audit_exit=$?

install_exit=0
npm --prefix "$workspace" ci --ignore-scripts --no-audit --no-fund \
    >"$receipts/npm-ci.log" 2>&1 || install_exit=$?

transport_exit=not-run
hardhat_exit=not-run
if [[ "$install_exit" -eq 0 ]]; then
    cp -- "$repo/scripts_v2/check_npm_transport.cjs" "$workspace/"
    transport_exit=0
    (cd "$workspace" && node --test check_npm_transport.cjs) \
        >"$receipts/transport.log" 2>&1 || transport_exit=$?

    hardhat_exit=0
    (
        cp -a -- "$verified"/{hardhat.config.js,contracts,test,artifacts} "$workspace/" &&
        cd "$workspace" &&
        DOTENV_CONFIG_PATH=/dev/null HARDHAT_DISABLE_TELEMETRY=true \
            ./node_modules/.bin/hardhat test --no-compile
    ) >"$receipts/hardhat.log" 2>&1 || hardhat_exit=$?
fi

printf 'npm audit=%s\nnpm ci=%s\ntransport=%s\nHardhat=%s\n' \
    "$audit_exit" "$install_exit" "$transport_exit" "$hardhat_exit" | tee "$receipts/exit-codes.txt"
node -e '
    const data = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
    console.log(JSON.stringify(data.metadata?.vulnerabilities ?? data.error ?? {}));
' "$receipts/npm-audit.json" || tail -n 8 "$receipts/npm-audit.stderr.log"
[[ "$audit_exit" = 0 && "$install_exit" = 0 && "$transport_exit" = 0 && "$hardhat_exit" = 0 ]]
