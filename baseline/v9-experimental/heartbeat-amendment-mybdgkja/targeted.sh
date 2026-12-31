#!/bin/bash
set -euo pipefail
set -C
root='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
cd "$root"
exec >"$out/targeted.log" 2>&1
printf 'started=%s base=%s\n' "$(date -Ins)" "$(git rev-parse HEAD)"
trap 'status=$?; printf "finished=%s exit=%s\n" "$(date -Ins)" "$status"' EXIT
python=/home/vishnu_prasad/chainforensics-v1-baseline/.venv/bin/python
export PYTHONDONTWRITEBYTECODE=1
"$python" -m pytest -q -p no:cacheprovider tests_v2/test_v7_health.py tests_v2/test_v7_heartbeat_contention.py tests_v2/test_gateway_sql.py
