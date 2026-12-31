# Sprint V3 final qualification

The full sweep binds its plan to the Git revision at launch. Keep that checkout at the same revision for retries. The recorded code qualification candidate is `d71ab6a`; `4f3f76c` adds the local gate report and receipts. Reserve the timing host for its single measured ledger worker. Use a separate host for audits, report generation, or deterministic simulation while measured runs are active.

## Parallel simulation and safe reuse

The existing runner skips matching complete receipts. If the coordinator needs to stop and resume, independent simulation workers can fill missing work while the coordinator is stopped. Use a separate checkout at the coordinator's exact `plan.json` source revision on each worker, with its existing Python environment. On distinct hosts, run the following with `FIRST_SEED=1001` on one worker and `FIRST_SEED=1006` on the other. Use separate shard directories. Keep all measured runs on the original timing host with the same toolchain and a single active worker.

```bash
cd '/mnt/d/project copy/ChainForensics' || exit $?
: "${FIRST_SEED:?Set FIRST_SEED to 1001 or 1006 for this simulation worker}"
"$HOME/chainforensics-v1-baseline/.venv/bin/python" -m scripts_v2.v3_sweep \
  --output "baseline/v3-simulation-$FIRST_SEED" --execution simulation \
  --first-seed "$FIRST_SEED" --seed-count 5 --events 120 --payload-bytes 512 --faults 24 \
  --batch-sizes 1 5 10 25 50 100 --flush-intervals-ms 10 50 250 --gas-price-gwei 20
```

Copy the shard receipt directories to the coordinator. Import them only while the main runner is stopped. Pass `--import-simulation-shard baseline/v3-simulation-1001 --import-simulation-shard baseline/v3-simulation-1006` to the finalizer command below, then resume using the original full-sweep command. The importer validates the source, configuration and workload of each complete simulation receipt and preserves existing complete receipts. When the original sweep is already progressing, continue it through completion unless a practical split can save time.

## Full receipt processing

```bash
cd '/mnt/d/project copy/ChainForensics' || exit $?
"$HOME/chainforensics-v1-baseline/.venv/bin/python" -m scripts_v2.v3_finalize baseline/v3-full-run
```

This checks the exact 660-run plan, complete commits for every event, matched seeded workloads, canonical digest equivalence and measured receipt provenance. It uses the existing report generator for confidence intervals, CSVs, figures and the Pareto frontier. `baseline/v3-full-run/report-final/adr-measured-results.md` supplies the measured tables for the ADR. The finalizer writes to `report-final` so the sweep can finish writing its own `report` directory independently. Review the result against the Synchronous and MerkleBatched recommendations for both workloads, then update the ADR with the observed trade-offs and any conflicting results. Preserve the provisional benchmark and smoke provenance and include the full result links in the gate report.

The focused qualification matched the active plan against all 660 required configurations and validated one completed measured receipt and one completed simulation receipt. A temporary copy with a missing event confirmation was rejected. A ten-seed statistics example rendered its confidence interval in the ADR table. The check ran with one thread at low scheduling priority and preserved the sweep receipts and checkout at `4f3f76c`.

Wait for `sweep-status.json` to record 660 complete runs with zero incomplete runs before running the finalizer in the timing checkout. Use `report-final/statistics.csv` to record the independent seed count and confidence interval for each claim. Include eligibility counts for fault rates and retain missing rates where eligibility is zero. Confirm the frontier against `report-final/pareto.csv` and report the measured conclusions separately from the simulation baseline. Record both the local qualification candidate and the sweep source revision alongside the final submission SHA.

## Owner-authorized dependency audits

Run the four network-dependent audits in one execution at the submission revision. Set `V3_SUBMISSION` to the exact commit if it differs from the checkout's HEAD. Receipts go under `baseline/v3-remote/<commit>/audits`. This uses the installed auditor and the committed locks without installing packages. Each command must exit 0. The npm threshold remains high.

```bash
cd '/mnt/d/project copy/ChainForensics' || exit $?
set -uo pipefail
submission=$(git rev-parse --verify "${V3_SUBMISSION:-HEAD}^{commit}") || exit $?
receipt="$PWD/baseline/v3-remote/$submission/audits"
audit=${CF_V2_PIP_AUDIT:-$HOME/chainforensics-v0-gate.9ShnPn/audit/bin/pip-audit}
test -x "$audit" && test "$(node --version)" = v22.22.1 || exit 1
mkdir -p "$receipt" || exit $?
archive=$(mktemp -d /tmp/cf-v3-audits.XXXXXX) || exit $?
git archive "$submission" | tar -x -C "$archive" || exit $?
printf '%s\n' "$submission" > "$receipt/commit.txt" || exit $?
: > "$receipt/exit-codes.txt" || exit $?
failed=0
audit_one() {
  local name=$1 rc=0
  shift
  "$@" > "$receipt/$name.log" 2>&1 || rc=$?
  printf '%s=%s\n' "$name" "$rc" | tee -a "$receipt/exit-codes.txt"
  if (( rc != 0 )); then failed=1; fi
}
audit_one v1-python-audit "$audit" --strict --disable-pip --no-deps -r "$archive/baseline/linux-pip-freeze.txt"
audit_one v2-runtime-audit "$audit" --strict --disable-pip --no-deps --require-hashes -r "$archive/dependencies_v2/requirements-linux.lock"
audit_one v2-test-audit "$audit" --strict --disable-pip --no-deps --require-hashes -r "$archive/dependencies_v2/requirements-test-linux.lock"
audit_one npm-audit npm --prefix "$archive/dependencies_v2/npm" audit --package-lock-only --audit-level=high --json
printf 'Audit receipts %s\n' "$receipt"
exit "$failed"
```

## Hosted submission and verification

After integrating the measured results and reviewing the committed submission, publish its SHA on a dedicated branch and open or update its PR targeting `main`. Ensure `v1-frozen` resolves to `2e98ef9269c0ff17b063709c7c46073649060eb7` on `origin` and include `v2-V2-approved` if the remote lacks it. Use the same SHA for the dependency audits and hosted receipt. The commands below verify an existing PR and preserve failed job logs. A failed transport or CLI command is an incomplete receipt. A job failure is a completed check with a failure conclusion. The seven named jobs must all succeed for the exact submission.

For an authorized submission, run `git push origin "$submission:refs/heads/v3-logging-research"` with `submission` set to the reviewed SHA. Open the PR with `gh pr create --base main --head v3-logging-research --title 'Sprint V3 logging research' --body 'Qualify the logging strategies, recovery, and measured research results for Sprint V3.'` if that branch has no PR. The verification block defaults to that branch and accepts an explicit PR number through `V3_PR`.

```bash
cd '/mnt/d/project copy/ChainForensics' || exit $?
set -uo pipefail
pr=${V3_PR:-v3-logging-research}
submission=$(git rev-parse --verify "${V3_SUBMISSION:-HEAD}^{commit}") || exit $?
receipt="$PWD/baseline/v3-remote/$submission/hosted"
mkdir -p "$receipt" || exit $?
printf '%s\n' "$submission" > "$receipt/commit.txt" || exit $?
git ls-remote --exit-code origin refs/tags/v1-frozen > "$receipt/frozen-ref.txt" || exit $?
test "$(cut -f1 "$receipt/frozen-ref.txt")" = 2e98ef9269c0ff17b063709c7c46073649060eb7 || exit 1
watch_rc=0
gh pr checks "$pr" --watch > "$receipt/watch.log" 2>&1 || watch_rc=$?
printf 'watch=%s\n' "$watch_rc" > "$receipt/exit-codes.txt"
gh pr view "$pr" --json headRefOid,statusCheckRollup,url > "$receipt/check-rollup.json" || exit $?
node - "$submission" "$receipt/check-rollup.json" > "$receipt/job-ids.txt" <<'JS' || exit $?
const fs = require('node:fs');
const [head, file] = process.argv.slice(2);
const rollup = JSON.parse(fs.readFileSync(file, 'utf8'));
if (head !== rollup.headRefOid) throw new Error('Pull request head does not match the submission');
for (const check of rollup.statusCheckRollup) {
  const job = /\/job\/(\d+)$/.exec(check.detailsUrl ?? '');
  if (job && check.conclusion === 'FAILURE') console.log(job[1]);
}
JS
while IFS= read -r job; do
  rc=0
  gh run view --job "$job" --log-failed > "$receipt/job-$job.log" 2>&1 || rc=$?
  printf 'job_%s_log=%s\n' "$job" "$rc" >> "$receipt/exit-codes.txt"
done < "$receipt/job-ids.txt"
rc=0
node - "$receipt/check-rollup.json" <<'JS' | tee "$receipt/verification.log" || rc=$?
const fs = require('node:fs');
const receipt = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const required = ['Lint (flake8)', 'regression', 'coverage-and-dependencies', 'Smart Contract Tests (Hardhat)',
  'security', 'Full Test Suite + Coverage', 'integrity'];
const outstanding = required.filter(name => !receipt.statusCheckRollup.some(check =>
  check.name === name && check.status === 'COMPLETED' && check.conclusion === 'SUCCESS'));
if (outstanding.length) {
  console.error(`Outstanding hosted checks: ${outstanding.join(', ')}`);
  process.exitCode = 1;
} else console.log(`All seven hosted checks passed for ${receipt.headRefOid}`);
JS
printf 'verification=%s\n' "$rc" >> "$receipt/exit-codes.txt"
printf 'Hosted receipts %s\n' "$receipt"
exit "$rc"
```
