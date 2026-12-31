#!/bin/bash
set -euo pipefail
set -C
root='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
cd "$root"
python=/home/vishnu_prasad/chainforensics-v1-baseline/.venv/bin/python
export PYTHONDONTWRITEBYTECODE=1
log() {
    local name="$1"
    shift
    local code=0
    printf 'command=' >"$out/$name.raw.log"
    printf '%q ' "$@" >>"$out/$name.raw.log"
    printf '\nstarted=%s\n' "$(date -Ins)" >>"$out/$name.raw.log"
    "$@" >>"$out/$name.raw.log" 2>&1 || code=$?
    printf '\nended=%s exit=%s\n' "$(date -Ins)" "$code" >>"$out/$name.raw.log"
    tail -8 "$out/$name.raw.log"
    return "$code"
}
log driver-syntax bash -n scripts_v2/qualify_v9.sh
log remaining-collection "$python" -m pytest -q --collect-only -p no:cacheprovider tests_v2/test_v9_experimental_oracle.py integration_v2/test_v9_experimental_chain.py
log updated-stateful-readiness "$python" -m scripts_v2.v9_experimental_stateful 91701 --preflight
