#!/usr/bin/env bash
# Execute one registered V9 experimental lane. Keep logs even on failure.
set -euo pipefail
set -C
test "$#" -ge 2
out="$(cd "$1" && pwd)"
lane="$2"
root="$(cd "$(dirname "$0")/.." && pwd)"
frozen=c8a962ff84545f7a9ad7c35b042588c0326fb5f2
python="${CF_V9_PYTHON:-$HOME/chainforensics-v1-baseline/.venv/bin/python}"
workspace="${CF_V2_CONTRACT_WORKSPACE:-/dev/shm/cf-controlled-20261231-myb1ir17-b}"
scanner="${CF_V3_GITLEAKS:-$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks}"
if [[ $# == 2 ]]; then
    mkdir "$out/$lane"
    exec >"$out/$lane/raw.log" 2>&1
    printf 'started=%s\n' "$(date -Ins)"
    status=0
    systemd-run --user --wait --pipe --collect --working-directory="$root" \
        -p CPUQuota=200% -p MemoryMax=4294967296 -p MemorySwapMax=0 \
        -p RuntimeMaxSec=1800 -p KillMode=control-group -p KillSignal=SIGKILL \
        /usr/bin/taskset -c 0,1 /bin/bash "$0" "$out" "$lane" inside || status=$?
    printf 'finished=%s\nexit=%s\n' "$(date -Ins)" "$status"
    printf '%s\n' "$status" >"$out/$lane/exit.txt"
    exit "$status"
fi

cd "$root"
candidate="$(git rev-parse HEAD)"
test "$(cat "$out/candidate.txt")" = "$candidate"
git diff --exit-code --quiet
git diff --cached --exit-code --quiet
git diff --quiet "$frozen" -- cf_v2 contracts contracts_v2 conftest.py hardhat.v2.config.js package.json requirements.txt
sha="$(git rev-parse "$candidate^{tree}")"
printf 'candidate=%s tree=%s runtime=%s lane=%s\n' "$candidate" "$sha" "$frozen" "$lane"
cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
test "$(cat "$cg/cpu.max")" = '200000 100000'
test "$(cat "$cg/memory.max")" = 4294967296
test "$(cat "$cg/memory.swap.max")" = 0
test "$(awk '/Cpus_allowed_list:/ {print $2}' /proc/self/status)" = 0-1
test "$(systemctl --user show -p RuntimeMaxUSec --value "$(basename "$cg")")" = 30min
cat "$cg"/{cpu.max,memory.max,memory.swap.max}
awk '/Cpus_allowed_list:/ {print}' /proc/self/status
snapshot() { date -Ins; cat /proc/pressure/{cpu,memory,io} "$cg"/{cpu.stat,memory.peak,memory.events}; }
snapshot
trap 'status=$?; snapshot; printf "inner_exit=%s\n" "$status"' EXIT

receipt="$out/$lane"
scratch="$(mktemp -d /dev/shm/cf-v9-final.XXXXXX)"
export TMPDIR="$scratch" COVERAGE_FILE="$scratch/.coverage" HARDHAT_DISABLE_TELEMETRY=true
export CF_V2_CONTRACT_WORKSPACE="$workspace" CF_V2_PYTHON="$python" PYTHONDONTWRITEBYTECODE=1
unset CF_V9_MATCHED_PREFLIGHT CF_V9_MATCHED_RECEIPTS PYTEST_ADDOPTS
test -x "$python"
test -d "$workspace/artifacts_v2"
test -s "$workspace/merkle-vectors.json"
printf 'scratch=%s\n' "$scratch"
cd "$root"

case "$lane" in
    protected-before|protected-after)
        for variant in original corrected; do
            mkdir "$scratch/$variant"
            node scripts_v2/prepare_ci.cjs "$scratch/$variant" "$variant"
            manifest=baseline/manifest.sha256
            [[ "$variant" != corrected ]] || manifest=baseline/v1-revised.sha256
            (cd "$scratch/$variant" && sha256sum -c "$root/$manifest") >"$receipt/$variant.log"
            test "$(awk '/: OK$/ {n++} END {print n}' "$receipt/$variant.log")" = 107
            echo "$variant verified 107/107"
        done
        mapfile -t paths < <(cut -c67- baseline/manifest.sha256 | tr -d '\r')
        mapfile -t contracts < <(git ls-tree -r --name-only v2-V8-approved -- contracts_v2)
        git -c core.safecrlf=false diff --exit-code v2-V8-approved -- "${paths[@]}" "${contracts[@]}" \
            baseline/manifest.sha256 baseline/v1-revised.sha256 baseline/ci-editor
        heartbeat=cf_v2/health/components.py
        original=cb6fc611262dabfcd2787784e64f27172b7671bf
        amended=7609fa8518c4caa3ad89724e3e5a2557b84cacb7
        test "$(git rev-parse 'v2-V7-approved^{commit}')" = ce3c649079985f5a0aa3cb68c20411f1e72d6193
        test "$(git rev-parse 'v2-V8-approved^{commit}')" = b5f1e0cdf2150faf646bcc4b5290eb2ee3dadb40
        test "$(git rev-parse "v2-V7-approved:$heartbeat")" = "$original"
        test "$(git rev-parse "v2-V8-approved:$heartbeat")" = "$original"
        test "$(git rev-parse "$candidate:$heartbeat")" = "$amended"
        git -c core.safecrlf=false diff --exit-code v2-V8-approved -- cf_v2/health ":(exclude)$heartbeat"
        git -c core.safecrlf=false diff --exit-code 71b8e77 -- cf_v2 ":(exclude)$heartbeat"
        printf 'Authorized V7 protected amendment: %s %s -> %s\n' "$heartbeat" "$original" "$amended"
        ;;
    focused)
        echo 'Focused p95 exception: historical evidence at 253fa1d; one deselected benchmark receives no pass credit.'
        "$python" -m pytest -q -rA -p no:cacheprovider --junitxml="$receipt/pytest.xml" \
            --cov=cf_v2.tx_firewall --cov-report=term --cov-report=json:"$receipt/coverage.json" --cov-fail-under=85 \
            --deselect integration_v2/test_v9_local.py::test_anchor_background_read_overhead \
            tests_v2/test_v9_{proxy,decoder,rules,policy,approval,journal,experimental_oracle}.py \
            integration_v2/test_v9_local.py
        ;;
    decoder|stateful)
        if [[ "$lane" == decoder ]]; then
            module=scripts_v2.v9_decoder_fuzz; first=91601; last=91608; cap=90; total_cap=900
        else
            module=scripts_v2.v9_experimental_stateful; first=91701; last=91708; cap=120; total_cap=1200
        fi
        begin=$SECONDS
        for seed in $(seq "$first" "$last"); do
            status=0
            timeout --kill-after=2 "$cap" "$python" -m "$module" "$seed" \
                >"$receipt/$seed.json" 2>"$receipt/$seed.stderr" || status=$?
            printf '%s %s exit=%s\n' "$(date -Ins)" "$seed" "$status"
            test "$status" = 0
            test "$((SECONDS-begin))" -le "$total_cap"
        done
        "$python" - "$lane" "$receipt" <<'PY'
from collections import Counter
from pathlib import Path
import json
import sys

lane, root = sys.argv[1:]
rows = [json.loads(file.read_text()) for file in sorted(Path(root).glob("[0-9]*.json"))]
assert len(rows) == 8 and len({row['seed'] for row in rows}) == 8
assert not any(row['preflight'] for row in rows)
counts = Counter()
if lane == 'decoder':
    fingerprints = [item for row in rows for item in row['input_fingerprints']]
    assert len(fingerprints) == len(set(fingerprints)) == 20000
    for row in rows:
        assert row['credited'] == 2500 and row['elapsed_seconds'] <= 90
        counts.update(row['families'])
    assert set(counts) == {'json_rpc', 'signed_envelope', 'registered_abi'}
    assert all(count >= 1000 for count in counts.values())
else:
    sequences = [json.dumps(item) for row in rows for item in row['sequences_inputs']]
    assert len(sequences) == len(set(sequences)) == 800
    for row in rows:
        assert row['sequences'] == 100 and row['credited_operations'] == 2400 and row['elapsed_seconds'] <= 120
        counts.update(row['operations'])
    assert sum(counts.values()) == 19200 and counts['fw03_allowlisted'] >= 1000
    for fault in ('rate_rollback', 'rate_forward_jump', 'approval_expired', 'approval_revision',
                  'approval_missing', 'approval_actor', 'approval_display', 'approval_replay',
                  'anchor_outage', 'anchor_lost_ack', 'anchor_lease', 'anchor_restart'):
        assert counts[fault] >= 32, (fault, counts[fault])
print(json.dumps(dict(counts), sort_keys=True))
PY
        ;;
    chains)
        "$python" -m pytest -q -rP -p no:cacheprovider --junitxml="$receipt/pytest.xml" \
            integration_v2/test_v9_experimental_chain.py
        ;;
    contracts)
        export CF_V2_MERKLE_VECTORS="$workspace/merkle-vectors.json"
        cd "$workspace"
        node node_modules/hardhat/dist/src/cli.js --config hardhat.v2.config.js --no-typechain test mocha
        ;;
    cumulative)
        # The cumulative lanes qualify V1–V8. V9 has dedicated focused, generated and chain lanes.
        export TMPDIR=/tmp
        export COVERAGE_RCFILE="$root/scripts_v2/v9_cumulative.coveragerc"
        export PYTEST_ADDOPTS="--ignore-glob=tests_v2/test_v9_*.py --ignore-glob=integration_v2/test_v9_*.py --cov-config='$COVERAGE_RCFILE'"
        if [[ -f "$out/cumulative-pythonpath.txt" ]]; then
            overlay="$(realpath "$(cat "$out/cumulative-pythonpath.txt")")"
            [[ "$overlay" == /dev/shm/cf-v9-pinned-test.*/overlay ]]
            export PYTHONPATH="$overlay"
            "$python" -c 'from importlib.metadata import version; import hypothesis, sortedcontainers; assert version("hypothesis") == "6.154.0"; assert version("sortedcontainers") == "2.4.0"; print("Pinned cumulative test overlay verified")'
        fi
        echo "V1–V8 coverage configuration: $COVERAGE_RCFILE"
        cat "$COVERAGE_RCFILE"
        bash scripts_v2/qualify_v2_gate.sh "$receipt/lanes"
        "$python" - "$receipt/lanes" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
for baseline in ('original', 'corrected'):
    report = json.loads((root / baseline / 'python-v2-coverage.json').read_text())
    assert 'cf_v2/gateway/app.py' in report['files']
    assert not any('cf_v2/tx_firewall/' in name for name in report['files'])
    percent = report['totals']['percent_covered']
    print(f'{baseline} V1–V8 cumulative coverage: {percent:.2f}%')
    assert percent >= 85
PY
        ;;
    security)
        export TMPDIR=/tmp
        tree="$(mktemp -d /tmp/cf-v9-final-tree.XXXXXX)"
        git -c core.autocrlf=false -c core.eol=lf archive "$candidate" | tar -x -C "$tree"
        bash scripts_v2/scan_secrets.sh "$scanner" git "$root" "$receipt/history"
        bash scripts_v2/scan_secrets.sh "$scanner" dir "$tree" "$receipt/tree"
        audit_source=3b7ba29b11b36b470c022b7a517571f88ac927c1
        git -c core.safecrlf=false diff --exit-code "$audit_source" "$candidate" -- baseline/linux-pip-freeze.txt \
            dependencies_v2 scripts_v2/qualify_v5_local.sh package.json package-lock.json requirements.txt
        audit=baseline/v7-qualification/f38c5159131520971188ec28c7e162e3c4c4f0ee/reuse/audit-exit-codes.txt
        test "$(grep -c '=0$' "$audit")" = 4
        cat "$audit"
        echo "Prior local audit source $audit_source bound to identical inputs. Hosted checks must re-audit."
        "$python" -m pip check
        ;;
    matched-1|matched-8)
        export CF_V9_MATCHED_RECEIPTS="$receipt"
        "$python" -m pytest -q -rP -p no:cacheprovider --junitxml="$receipt/pytest.xml" \
            "integration_v2/test_v9_experimental_matched.py::test_matched_experimental[${lane#matched-}]"
        ;;
    *) exit 64 ;;
esac

