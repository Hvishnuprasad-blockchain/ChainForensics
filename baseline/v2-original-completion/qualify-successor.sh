#!/usr/bin/env bash
set -euo pipefail
set -C

root=$(git rev-parse --show-toplevel)
cd "$root"
candidate=${1:?Pass the exact implementation commit}
out=$(realpath -m "${2:?Pass a new receipt directory}")
lane=${3:?Pass cumulative, focused, security, diagnostic, matched-1 or matched-8}
python="$HOME/chainforensics-v1-baseline/.venv/bin/python"
test "$(git rev-parse HEAD)" = "$candidate"
if [[ "$lane" == after-cumulative && $# == 3 ]]; then
    deadline=$((SECONDS + 1800))
    until [[ -f "$out/cumulative/exit.txt" ]]; do
        (( SECONDS < deadline )) || exit 1
        sleep 3
    done
    result=0
    for followup in focused security diagnostic; do
        bash "$0" "$candidate" "$out" "$followup" || result=1
    done
    exit "$result"
fi
if [[ $# == 3 ]]; then
    mkdir -p "$out"
    mkdir "$out/$lane"
    exec >"$out/$lane/raw.log" 2>&1
    status=0
    systemd-run --user --wait --pipe --collect --same-dir \
        -p CPUQuota=200% -p MemoryMax=4294967296 -p MemorySwapMax=0 \
        -p RuntimeMaxSec=1800 -p KillMode=control-group -p KillSignal=SIGKILL \
        /usr/bin/taskset -c 0,1 bash "$0" "$candidate" "$out" "$lane" inner || status=$?
    printf '%s\n' "$status" >"$out/$lane/exit.txt"
    exit "$status"
fi

export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.safecrlf GIT_CONFIG_VALUE_0=false
git diff --quiet "$candidate" --
git diff --cached --quiet "$candidate" --
receipt="$out/$lane"
printf 'candidate=%s tree=%s lane=%s\n' "$candidate" "$(git rev-parse "$candidate^{tree}")" "$lane"
cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
test "$(cat "$cg/cpu.max")" = '200000 100000'
test "$(cat "$cg/memory.max")" = 4294967296
test "$(cat "$cg/memory.swap.max")" = 0
test "$(awk '/Cpus_allowed_list:/ {print $2}' /proc/self/status)" = 0-1
test "$(systemctl --user show -p RuntimeMaxUSec --value "$(basename "$cg")")" = 30min
trap 'status=$?; cat "$cg"/{cpu.stat,memory.peak,memory.events}; printf "inner_exit=%s\n" "$status"' EXIT
export CF_V2_PYTHON="$python" HARDHAT_DISABLE_TELEMETRY=true PYTHONDONTWRITEBYTECODE=1
unset CF_V9_MATCHED_PREFLIGHT CF_V9_MATCHED_RECEIPTS CF_V9_ORIGINAL_DIAGNOSTIC PYTEST_ADDOPTS

case "$lane" in
    cumulative)
        export CF_V2_CONTRACT_WORKSPACE=/dev/shm/cf-controlled-20261231-myb1ir17-b
        export COVERAGE_RCFILE="$root/scripts_v2/v9_cumulative.coveragerc"
        export PYTHONPATH=/dev/shm/cf-v9-pinned-test.q9sOiW/overlay
        export PYTEST_ADDOPTS="--ignore-glob=tests_v2/test_v9_*.py --ignore-glob=integration_v2/test_v9_*.py --cov-config='$COVERAGE_RCFILE'"
        "$python" -c 'from importlib.metadata import version; assert version("hypothesis") == "6.154.0" and version("sortedcontainers") == "2.4.0"'
        bash scripts_v2/qualify_v2_gate.sh "$receipt/lanes"
        "$python" - "$receipt/lanes" <<'PY'
import json
import sys
from pathlib import Path

for variant in ('original', 'corrected'):
    report = json.loads((Path(sys.argv[1]) / variant / 'python-v2-coverage.json').read_text())
    assert 'cf_v2/gateway/app.py' in report['files']
    assert not any('cf_v2/tx_firewall/' in name for name in report['files'])
    percent = report['totals']['percent_covered']
    print(f'{variant} V1–V8 coverage: {percent:.2f}%')
    assert percent >= 85
PY
        ;;
    focused)
        export CF_V2_CONTRACT_WORKSPACE=/dev/shm/cf-original-nft
        export COVERAGE_FILE="$receipt/.coverage"
        git diff --exit-code fd38624 "$candidate" -- cf_v2/tx_firewall/{proxy,anchor,rules,abi_registry,decoder,rate_limit,simulation,migration}.py \
            integration_v2/{test_v9_local,test_local_ledger}.py contracts_v2/PolicyLedger.sol dependencies_v2/npm
        node --input-type=commonjs <<'JS'
const assert = require('node:assert/strict');
const artifact = '/artifacts_v2/contracts_v2/PolicyLedger.sol/PolicyLedger.json';
const previous = require('/dev/shm/cf-controlled-20261231-myb1ir17-b' + artifact);
const successor = require(process.env.CF_V2_CONTRACT_WORKSPACE + artifact);
for (const key of ['abi', 'bytecode', 'deployedBytecode']) assert.deepEqual(successor[key], previous[key]);
console.log('PolicyLedger ABI and bytecode match the focused timing workspace');
JS
        "$python" <<'PY'
import ast
import subprocess

path = 'cf_v2/tx_firewall/journal.py'
methods = {'__init__', '_check_scope', '_connect', '_write', 'initialize', '_digest', '_capacity',
           '_head', '_insert', 'append', 'verify'}


class MonitorOnly(ast.NodeTransformer):
    def visit_If(self, node):
        if ast.unparse(node.test) in {"self.scope['mode'] == 'enforce'", "mode == 'enforce'"}:
            assert not node.orelse
            return None
        return self.generic_visit(node)


def monitor_journal(revision):
    source = subprocess.check_output(['git', 'show', f'{revision}:{path}'], text=True)
    source_tree = ast.parse(source)
    journal = next(node for node in source_tree.body if isinstance(node, ast.ClassDef) and node.name == 'DecisionJournal')
    return {node.name: ast.dump(MonitorOnly().visit(node)) for node in journal.body
            if isinstance(node, ast.FunctionDef) and node.name in methods}


assert monitor_journal('fd38624') == monitor_journal('HEAD')
print('Monitor journal methods match fd38624 after removing enforce-only branches')
PY
        "$python" -m pytest -q -ra -p no:cacheprovider --junitxml="$receipt/pytest.xml" \
            --cov=cf_v2.tx_firewall --cov-report=term --cov-report=json:"$receipt/coverage.json" --cov-fail-under=85 \
            --deselect integration_v2/test_v9_local.py::test_anchor_background_read_overhead \
            tests_v2/test_v9_{proxy,decoder,rules,policy,approval,journal,experimental_oracle}.py \
            tests_v2/test_gateway_sql.py tests_v2/test_hashing_rule.py \
            integration_v2/test_v9_local.py integration_v2/test_v9_enforce.py
        ;;
    security)
        tree=$(mktemp -d /tmp/cf-successor-security.XXXXXX)
        scanner="$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks"
        git -c core.autocrlf=false -c core.eol=lf archive "$candidate" | tar -x -C "$tree"
        mapfile -t protected < <(cut -c67- baseline/manifest.sha256 | tr -d '\r')
        mapfile -t contracts < <(git ls-tree -r --name-only v2-V8-approved -- contracts_v2)
        git diff --exit-code v2-V8-approved "$candidate" -- "${protected[@]}" "${contracts[@]}" \
            baseline/manifest.sha256 baseline/v1-revised.sha256 baseline/ci-editor
        git diff --exit-code a1ab472 "$candidate" -- cf_v2/health dependencies_v2 package.json package-lock.json \
            requirements.txt baseline/linux-pip-freeze.txt
        test "$(git rev-parse "$candidate:cf_v2/health/components.py")" = 7609fa8518c4caa3ad89724e3e5a2557b84cacb7
        printf '%s\n' "$candidate" > "$receipt/candidate.txt"
        printf 'Protected diff and authorized V7 amendment verified\n'
        bash scripts_v2/scan_secrets.sh "$scanner" git "$root" "$receipt/history"
        bash scripts_v2/scan_secrets.sh "$scanner" dir "$tree" "$receipt/tree"
        "$python" -m pip check
        bash scripts_v2/qualify_v5_local.sh "$receipt/dependencies" audits
        ;;
    diagnostic)
        export CF_V2_CONTRACT_WORKSPACE=/dev/shm/cf-original-nft
        export CF_V9_ORIGINAL_DIAGNOSTIC="$receipt"
        node_hook=$(mktemp -d /tmp/cf-node-timing.XXXXXX)
        cp scripts_v2/v9_anchor_node_timing.cjs "$node_hook/"
        export NODE_OPTIONS="--require=$node_hook/v9_anchor_node_timing.cjs"
        export CF_V9_NODE_TRACE="$receipt/node-timing.jsonl"
        "$python" -m pytest -q -s -p no:cacheprovider \
            baseline/v2-original-completion/trace_matched_boundaries.py
        ;;
    matched-1|matched-8)
        export CF_V2_CONTRACT_WORKSPACE=/dev/shm/cf-original-nft
        export CF_V9_MATCHED_RECEIPTS="$receipt"
        "$python" -m pytest -q -s -p no:cacheprovider \
            "integration_v2/test_v9_experimental_matched.py::test_matched_experimental[${lane#matched-}]"
        ;;
    *) exit 64 ;;
esac
