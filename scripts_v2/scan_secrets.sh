#!/usr/bin/env bash
set -euo pipefail
test "$#" -eq 4
scanner=$1
mode=$2
target=$3
output=$4
case "$mode" in
    git|dir) ;;
    *) printf 'Expected scan mode git or dir\n' >&2; exit 2 ;;
esac

raw_report=$(mktemp)
trap 'rm -f -- "$raw_report"' EXIT
status=0
"$scanner" "$mode" --no-banner --redact=100 --exit-code=23 \
    --report-format=json --report-path="$raw_report" "$target" > "$output.log" 2>&1 || status=$?
node "$(dirname -- "${BASH_SOURCE[0]}")/review_secret_findings.cjs" \
    "$mode" "$target" "$raw_report" "$output.findings.json" "$status" | tee "$output.status.txt"
