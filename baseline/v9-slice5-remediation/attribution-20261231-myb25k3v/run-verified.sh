#!/bin/bash
set -euo pipefail
set -C
dir="$(cd "$(dirname "$0")" && pwd)"
lane="$1"
mode="$2"
if [[ $# == 2 ]]; then
  exec >"$dir/$lane.log" 2>&1
  exec systemd-run --user --unit="cf-$(basename "$dir")-$lane" --wait --pipe --collect -p CPUQuota=200% -p MemoryMax=4294967296 -p MemorySwapMax=0 -p RuntimeMaxSec=1800 -p KillMode=control-group -p KillSignal=SIGKILL /usr/bin/taskset -c 0,1 /bin/bash "$0" "$lane" "$mode" inside
fi
root='/mnt/d/project copy/ChainForensics'
compiled=/dev/shm/cf-controlled-20261231-myb1ir17-b
python=/home/vishnu_prasad/chainforensics-v1-baseline/.venv/bin/python
cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
echo "lane=$lane mode=$mode date=$(date -Ins) cgroup=$cg"
for item in cpu.max memory.max memory.swap.max; do
  printf '%s=' "$item"
  cat "$cg/$item"
done
test "$(cat "$cg/cpu.max")" = '200000 100000'
test "$(cat "$cg/memory.max")" = 4294967296
test "$(cat "$cg/memory.swap.max")" = 0
awk '/^Cpus_allowed_list:/ {print; if ($2 != "0-1") exit 1}' /proc/self/status
runtime="$(systemctl --user show -p RuntimeMaxUSec --value "$(basename "$cg")")"
echo "RuntimeMaxUSec=$runtime"
test "$runtime" = 30min
snapshot() { date -Ins; cat /proc/loadavg /proc/pressure/{cpu,memory,io} "$cg"/{cpu.stat,memory.peak,memory.events}; }
snapshot
start=$SECONDS
trap 'rc=$?; printf "lane=%s elapsed_s=%s exit=%s\n" "$lane" "$((SECONDS-start))" "$rc"; snapshot' EXIT
cd "$root"
export PYTHONDONTWRITEBYTECODE=1 HARDHAT_DISABLE_TELEMETRY=true
if [[ "$mode" == protected ]]; then
  git rev-parse --verify 7161e50
  git -c core.safecrlf=false diff --exit-code 7161e50 -- cf_v2 contracts_v2 test_v2 tests_v2 integration_v2 conftest.py pytest.ini hardhat.v2.config.js package.json
  checks=$(mktemp -d /tmp/cf-diagnostic-protected.XXXXXX)
  for variant in original corrected; do
    mkdir "$checks/$variant"
    node scripts_v2/prepare_ci.cjs "$checks/$variant" "$variant"
    manifest=baseline/manifest.sha256
    [[ "$variant" != corrected ]] || manifest=baseline/v1-revised.sha256
    result="$(cd "$checks/$variant" && sha256sum -c "$root/$manifest")"
    count="$(printf '%s\n' "$result" | awk '/: OK$/ { n++ } END {print n}')"
    test "$count" = 107
    echo "$variant independent read-back: $count/107"
  done
  mapfile -t paths < <(cut -c67- baseline/manifest.sha256 | tr -d '\r')
  mapfile -t contracts < <(git ls-tree -r --name-only v2-V8-approved -- contracts_v2)
  git -c core.safecrlf=false diff --exit-code v2-V8-approved -- "${paths[@]}" "${contracts[@]}" baseline/manifest.sha256 baseline/v1-revised.sha256 baseline/ci-editor
  echo 'Protected diff against V8 approval is empty.'
  exit
fi
test -f "$dir/registration.txt"
if [[ "$lane" == intervention-* ]]; then test -f "$dir/intervention.txt"; fi
scratch="/dev/shm/cf-$(basename "$dir")-$lane"
mkdir "$scratch"
cp scripts_v2/v9_anchor_node_timing.cjs "$scratch/node-timing.cjs"
node --check "$scratch/node-timing.cjs"
"$python" -c 'import ast,pathlib; ast.parse(pathlib.Path("scripts_v2/v9_anchor_profile.py").read_text())'
export TMPDIR="$scratch" CF_V2_CONTRACT_WORKSPACE="$compiled"
export CF_V9_DIAGNOSTIC_MODE="$mode" CF_V9_NODE_TRACE="$scratch/node.jsonl"
export NODE_OPTIONS="--require=$scratch/node-timing.cjs"
unset CF_V9_PROFILE_IDLE_CONTROL
test -s "$compiled/artifacts_v2/contracts_v2/PolicyLedger.sol/PolicyLedger.json"
test -s "$compiled/merkle-vectors.json"
if [[ "$mode" == readiness ]]; then
    "$python" - <<'PY'
import os
from pathlib import Path
import json
import requests
from integration_v2.test_local_ledger import local_node

fixture = local_node.__wrapped__()
try:
    node, artifact = next(fixture)
    assert node.eth.chain_id == 31337 and artifact.is_file()
    reply = requests.post(node.provider.endpoint_uri, timeout=2,
                          headers={'x-cf-v9-profile': 'p0'},
                          json={'jsonrpc': '2.0', 'id': 0, 'method': 'eth_blockNumber', 'params': []})
    assert reply.json()['id'] == 0 and 'result' in reply.json()
    rows = [json.loads(line) for line in Path(os.environ['CF_V9_NODE_TRACE']).read_text().splitlines()]
    assert len(rows) == 1 and rows[0]['tag'] == 'p0' and rows[0]['end'] >= rows[0]['start'], rows
    print('Readiness only: tagged local request emitted one aligned node record.')
finally:
    fixture.close()
PY
    cp --no-clobber "$CF_V9_NODE_TRACE" "$dir/$lane-node.jsonl"
    exit

fi
rc=0
"$python" -m pytest -q -rP -s -p no:cacheprovider -p scripts_v2.v9_anchor_profile --basetemp "$scratch/pytest" integration_v2/test_v9_local.py::test_anchor_background_read_overhead || rc=$?
if [[ -f "$CF_V9_NODE_TRACE" ]]; then cp --no-clobber "$CF_V9_NODE_TRACE" "$dir/$lane-node.jsonl"; fi
exit "$rc"
