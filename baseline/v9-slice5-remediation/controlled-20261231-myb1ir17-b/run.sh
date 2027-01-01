#!/bin/bash
set -euo pipefail
set -C
dir="$(cd "$(dirname "$0")" && pwd)"
lane="$1"
if [[ $# == 1 ]]; then
  exec >"$dir/$lane.log" 2>&1
  exec systemd-run --user --unit="cf-$(basename "$dir")-$lane" --wait --pipe --collect -p CPUQuota=200% -p MemoryMax=4294967296 -p MemorySwapMax=0 -p RuntimeMaxSec=1800 -p KillMode=control-group -p KillSignal=SIGKILL /usr/bin/taskset -c 0,1 /bin/bash "$0" "$lane" inside
fi
root='/mnt/d/project copy/ChainForensics'
work="/dev/shm/cf-$(basename "$dir")"
python=/home/vishnu_prasad/chainforensics-v1-baseline/.venv/bin/python
modules=/home/vishnu_prasad/chainforensics-zod-test.xtikvk/node_modules
export TMPDIR="$work/tmp" CF_V2_CONTRACT_WORKSPACE="$work" HARDHAT_DISABLE_TELEMETRY=true
export CF_V2_MERKLE_VECTORS="$work/merkle-vectors.json"
export PYTHONDONTWRITEBYTECODE=1 COVERAGE_FILE="$work/$lane.coverage"
cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
echo "lane=$lane date=$(date -Ins) cgroup=$cg"
for item in cpu.max memory.max memory.swap.max; do
  printf '%s=' "$item"
  cat "$cg/$item"
done
test "$(cat "$cg/cpu.max")" = '200000 100000'
awk '/^Cpus_allowed_list:/ {print; if ($2 != "0-1") exit 1}' /proc/self/status
test "$(cat "$cg/memory.max")" = '4294967296'
test "$(cat "$cg/memory.swap.max")" = '0'
runtime="$(systemctl --user show -p RuntimeMaxUSec --value "$(basename "$cg")")"
echo "RuntimeMaxUSec=$runtime"
test "$runtime" = 30min
snapshot() {
  date -Ins
  cat /proc/loadavg /proc/pressure/{cpu,memory,io} "$cg"/{cpu.stat,memory.peak,memory.events}
}
snapshot
start=$SECONDS
trap 'rc=$?; printf "lane=%s elapsed_s=%s exit=%s\n" "$lane" "$((SECONDS-start))" "$rc"; snapshot' EXIT
cd "$root"
git rev-parse --verify 7161e50
git diff --exit-code 7161e50 -- cf_v2 contracts_v2 test_v2 tests_v2 integration_v2 conftest.py pytest.ini hardhat.v2.config.js package.json
case "$lane" in
 protected*)
  checks=$(mktemp -d /tmp/cf-protected.XXXXXX)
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
  git diff --exit-code v2-V8-approved -- "${paths[@]}" "${contracts[@]}" baseline/manifest.sha256 baseline/v1-revised.sha256 baseline/ci-editor
  echo 'Protected diff against V8 approval is empty.'
  ;;
 setup)
  test "$(node --version)" = v22.22.1
  "$python" -V
  node scripts_v2/zod_compat/apply.cjs "$(dirname "$modules")" --check
  mkdir "$work" "$TMPDIR"
  df -hT "$work" /tmp "$root"
  cp package.json hardhat.v2.config.js "$work/"
  cp -r contracts_v2 test_v2 "$work/"
  ln -s "$modules" "$work/node_modules"
  "$python" -m scripts_v2.merkle_vectors >"$CF_V2_MERKLE_VECTORS"
  "$python" -m json.tool "$CF_V2_MERKLE_VECTORS" >/dev/null
  "$python" -c 'import httpx, pytest_cov, web3, integration_v2.test_v9_local'
  cd "$work"
  node node_modules/hardhat/dist/src/cli.js --config hardhat.v2.config.js --no-typechain compile
  test -s artifacts_v2/contracts_v2/PolicyLedger.sol/PolicyLedger.json
  test -s artifacts_v2/contracts_v2/ForensicLedgerV2.sol/ForensicLedgerV2.json
  ;;
 readiness)
  "$python" - <<'PY'
import os
import sqlite3
import tempfile
from pathlib import Path
from integration_v2.test_local_ledger import local_node

fixture = local_node.__wrapped__()
try:
    node, contract = next(fixture)
    assert node.eth.chain_id == 31337 and contract.is_file()
    assert len(node.eth.accounts) > 2
    with tempfile.TemporaryDirectory() as temp:
        db = sqlite3.connect(Path(temp) / 'storage-check.db')
        with db:
            assert db.execute('PRAGMA journal_mode=WAL').fetchone()[0] == 'wal'
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE readiness(data BLOB)')
            db.execute('INSERT INTO readiness VALUES (zeroblob(4194304))')
        group = '/sys/fs/cgroup' + Path('/proc/self/cgroup').read_text().strip().split(':', 2)[2]
        stats = dict(row.split() for row in Path(group, 'memory.stat').read_text().splitlines())
        assert int(stats['shmem']) >= 4194304, stats
        print(f"Fixture chain ready; TMPDIR={os.environ['TMPDIR']}; charged tmpfs shmem={stats['shmem']} bytes")
        db.close()
finally:
    fixture.close()
PY
  ;;
 full)
  "$python" -m pytest -q -rP -p no:cacheprovider --basetemp "$TMPDIR/$lane" --cov=cf_v2.tx_firewall.anchor --cov=cf_v2.tx_firewall.guardian --cov=cf_v2.tx_firewall.migration --cov-report=term-missing --cov-report=json:"$dir/coverage.json" --cov-fail-under=85 tests_v2/test_v9_journal.py integration_v2/test_v9_local.py tests_v2/test_v9_approval.py tests_v2/test_v9_proxy.py tests_v2/test_v9_decoder.py tests_v2/test_v9_rules.py tests_v2/test_v9_policy.py tests_v2/test_gateway.py tests_v2/test_flags.py tests_v2/test_hashing_rule.py
  ;;
 repeat-[1-5])
  "$python" -m pytest -q -rP -p no:cacheprovider --basetemp "$TMPDIR/$lane" integration_v2/test_v9_local.py::test_anchor_background_read_overhead
  ;;
 contracts)
  cd "$work"
  node node_modules/hardhat/dist/src/cli.js --config hardhat.v2.config.js --no-typechain test mocha
  ;;
 *) exit 64 ;;
esac
