#!/bin/bash
set -euo pipefail
set -C
out="$(cd "$(dirname "$0")" && pwd)"
root='/mnt/d/project copy/ChainForensics'
python=/home/vishnu_prasad/chainforensics-v1-baseline/.venv/bin/python
mkdir "$out/cumulative-recovery"
log="$out/cumulative-recovery/setup.log"
exec >"$log" 2>&1
trap 'code=$?; printf "ended=%s exit=%s\n" "$(date -Ins)" "$code"' EXIT
printf 'started=%s setup-only dependency recovery from verified cache\n' "$(date -Ins)"
cd "$root"
scratch="$(mktemp -d /dev/shm/cf-v9-pinned-test.XXXXXX)"
mkdir "$scratch/wheels"
cp "$HOME/.cache/pip/http-v2/6/1/d/7/d/61d7d1801c40d876777019a4d6c487dbcf3033b0bf0bf443241b8fff.body" \
   "$scratch/wheels/sortedcontainers-2.4.0-py2.py3-none-any.whl"
cp "$HOME/.cache/pip/http-v2/f/a/3/6/e/fa36e2a9744c635a364e9845d41be8187d4b783080589c1afb6711b8.body" \
   "$scratch/wheels/hypothesis-6.154.0-py3-none-any.whl"
"$python" -m pip install --no-index --no-deps --require-hashes --find-links "$scratch/wheels" \
    --target "$scratch/overlay" -r dependencies_v2/requirements-test-linux.lock
PYTHONPATH="$scratch/overlay" "$python" -c 'from importlib.metadata import version; import hypothesis, sortedcontainers; print(version("hypothesis"), version("sortedcontainers"))'
cp "$out/lanes/candidate.txt" "$out/cumulative-recovery/candidate.txt"
mkdir "$out/cumulative-recovery/cumulative"
receipt="$out/cumulative-recovery/cumulative"
status=0
systemd-run --user --wait --pipe --collect --working-directory="$root" \
    -p CPUQuota=200% -p MemoryMax=4294967296 -p MemorySwapMax=0 -p RuntimeMaxSec=1800 \
    -p KillMode=control-group -p KillSignal=SIGKILL \
    /usr/bin/taskset -c 0,1 env PYTHONPATH="$scratch/overlay" /bin/bash "$root/scripts_v2/qualify_v9.sh" \
        "$out/cumulative-recovery" cumulative inside >"$receipt/raw.log" 2>&1 || status=$?
printf '%s\n' "$status" >"$receipt/exit.txt"
exit "$status"
