#!/usr/bin/env bash
set -euo pipefail
out=$(realpath -m -- "${1:?Pass the V5 receipt directory}")
phase=${2:-focused}
python=${CF_V2_PYTHON:-$HOME/chainforensics-v1-baseline/.venv/bin/python}
export PYTHONPATH=${PYTHONPATH:-/tmp/cf-v2-slice1.zLXTZj/test-dependencies}
export CF_V2_CONTRACT_WORKSPACE=${CF_V2_CONTRACT_WORKSPACE:-/tmp/cf-v2-ledger.SsVvqu}
export CF_V3_GITLEAKS=${CF_V3_GITLEAKS:-$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks}
stage=$(mktemp -d /tmp/cf-v5-db.XXXXXX)
export CHAINFORENSIS_DATABASE_URL="sqlite:///$stage/frozen.sqlite3"
mkdir -p "$out"
git rev-parse HEAD > "$out/$phase-base.txt"
trap 'printf "%s\n" "$?" > "$out/$phase-exit.txt"' EXIT

case "$phase" in
  focused)
    "$python" -m pytest -q -p no:cacheprovider tests_v2/test_v5_monitor.py tests_v2/test_flags.py \
      tests_v2/test_hashing_rule.py tests_v2/test_gateway.py tests_v2/test_gateway_sql.py \
      integration_v2/test_local_ledger.py::test_v5_rpc_findings_reach_the_approved_ledger \
      --cov=cf_v2.monitoring --cov=cf_v2.alerts --cov=cf_v2.notification_channels --cov=cf_v2.live_service \
      --cov-report="json:$out/v5-coverage.json" --cov-report=term > "$out/focused.log" 2>&1
    "$python" -m scripts_v2.v5_latency > "$out/fake-latency.json"
    ;;
  dataset)
    "$python" -m scripts_v2.v5_dataset > "$out/cicids-replay.json"
    ;;
  cumulative)
    bash scripts_v2/qualify_v3_local.sh "$out/cumulative"
    ;;
  audits)
    audit=${CF_V2_PIP_AUDIT:-$HOME/chainforensics-v0-gate.9ShnPn/audit/bin/pip-audit}
    git archive HEAD baseline/linux-pip-freeze.txt dependencies_v2 | tar -x -C "$stage"
    failures=0
    : > "$out/audit-exit-codes.txt"
    audit_one() {
        local name=$1 status=0
        shift
        "$@" > "$out/audit-$name.log" 2>&1 || status=$?
        printf "%s=%s\n" "$name" "$status" >> "$out/audit-exit-codes.txt"
        if ((status != 0)); then failures=1; fi
    }
    audit_one v1-python "$audit" --strict --disable-pip --no-deps -r "$stage/baseline/linux-pip-freeze.txt"
    audit_one v2-runtime "$audit" --strict --disable-pip --no-deps --require-hashes -r "$stage/dependencies_v2/requirements-linux.lock"
    audit_one v2-test "$audit" --strict --disable-pip --no-deps --require-hashes -r "$stage/dependencies_v2/requirements-test-linux.lock"
    audit_one npm npm --prefix "$stage/dependencies_v2/npm" audit --package-lock-only --audit-level=high --json
    exit "$failures"
    ;;
  *)
    exit 2
    ;;
esac
