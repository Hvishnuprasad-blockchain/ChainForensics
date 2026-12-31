#!/bin/bash
set -euo pipefail
set -C
out="$(cd "$(dirname "$0")" && pwd)"
exec >"$out/matched-driver-readiness-cwd.log" 2>&1
echo "started $(date -Ins) frozen 7161e50972baba8782f5753d200cbecba07d4cdd"
trap 'code=$?; printf "ended %s exit=%s\n" "$(date -Ins)" "$code"' EXIT
root='/mnt/d/project copy/ChainForensics'
workspace=/dev/shm/cf-controlled-20261231-myb1ir17-b
scratch="$(mktemp -d /dev/shm/cf-v9-driver.XXXXXX)"
printf 'fixture scratch=%s\n' "$scratch"
cd "$root"
systemd-run --user --working-directory="$root" --wait --pipe --collect -p CPUQuota=200% -p MemoryMax=4294967296 -p MemorySwapMax=0 -p RuntimeMaxSec=1800 -p KillMode=control-group /usr/bin/taskset -c 0,1 env PYTHONDONTWRITEBYTECODE=1 CF_V2_CONTRACT_WORKSPACE="$workspace" TMPDIR="$scratch" CF_V9_MATCHED_PREFLIGHT=1 /home/vishnu_prasad/chainforensics-v1-baseline/.venv/bin/python -m pytest -q -s -p no:cacheprovider --basetemp "$scratch/pytest" 'integration_v2/test_v9_experimental_matched.py::test_matched_experimental[8]'
