# V1 security events and dependency audits

Use `cf_v2.security_event.SecurityEvent.model_validate(data)` or `model_validate_json(data)` at a v2 input boundary. The schema requires all ten fields, including a nullable `incident_ref`, and normalizes offset-aware timestamps to UTC. Entities have a `kind` and a bounded `value`. Confidence is a finite number from 0 to 1. Details currently allow only source and destination ports. Add new details as explicitly typed fields after reviewing them for disclosure risk.

`adapt_v1_event(event, incident_ref=...)` imports dictionaries from the frozen v1 forensic event builder. The v1 flow ID becomes the event ID, the original timestamp supplies the UTC time, and the source IP supplies the entity. The caller can supply an existing incident reference. The adapter uses a V1 mapping for severity and stage and assigns `unknown` severity and `none` stage to an unmapped label. The adapter copies only validated event fields and two optional ports. Raw features, destination addresses, and other metadata stay in the v1 record. Use the returned event in a future flagged consumer. V1 adds no active consumer.

## Locks

- `dependencies_v2/requirements-linux.lock` pins Pydantic and its full runtime dependency closure for CPython 3.14 on Ubuntu x86-64, with wheel hashes from the verified V0 install report. The WSL verification reuses the installed versions. The frozen V0 environment supplies the v1 application and pytest dependencies for cumulative regression.
- `dependencies_v2/npm/package-lock.json` pins the shared Hardhat toolchain used for v2 regression. The direct versions match the verified V0 npm resolution and the transitive versions and integrity fields come from the frozen lock. The Windows-only EDR binary remains an optional platform dependency in this WSL2 and CI lock.

## Audit policy

CI runs `pip-audit` against the hash-locked Python requirements and `npm audit` against the npm lock. npm returns a failing exit status for high and critical advisories. The standard `pip-audit` report can lack severity, so CI fails on every Python advisory. Audit command failures also fail the job.

Request a time-limited exception in the pull request with the affected lock and package version, advisory ID and aliases, known severity, assessment of the affected feature, compensating controls, a fix owner, and an expiry date in UTC. The repository owner must explicitly approve the recorded exception before a release decision. Both audit commands keep reporting the finding and their original exit status. Resolve or reassess the finding at expiry and record the outcome in the pull request.

## Manual audit commands

Run this in the verified Ubuntu WSL2 environment. The audit commands require network access. The block reuses the V0 auditor if available and installs it into an isolated temporary environment only when needed. Keep both receipts and return the last 20 lines of each with the exit codes.

```bash
(
  set -uo pipefail
  cd '/mnt/d/project copy/ChainForensics' || exit 1
  v1_audit_dir=$(mktemp -d) || exit 1
  v1_pip_audit=
  for candidate in "$HOME"/chainforensics-v0-gate.*/audit/bin/pip-audit; do
    if [[ -x "$candidate" ]]; then v1_pip_audit=$candidate; break; fi
  done
  if [[ -z "$v1_pip_audit" ]]; then
    python3 -m venv "$v1_audit_dir/tool" >"$v1_audit_dir/setup.log" 2>&1 &&
      "$v1_audit_dir/tool/bin/python" -m pip install pip-audit==2.9.0 >>"$v1_audit_dir/setup.log" 2>&1
    if [[ $? -ne 0 ]]; then tail -n 20 "$v1_audit_dir/setup.log"; exit 1; fi
    v1_pip_audit="$v1_audit_dir/tool/bin/pip-audit"
  fi
  "$v1_pip_audit" --strict --disable-pip --no-deps --require-hashes \
    -r dependencies_v2/requirements-linux.lock >"$v1_audit_dir/pip-audit.log" 2>&1
  v1_pip_exit=$?
  npm --prefix dependencies_v2/npm audit --package-lock-only --audit-level=high \
    >"$v1_audit_dir/npm-audit.log" 2>&1
  v1_npm_exit=$?
  tail -n 20 "$v1_audit_dir/pip-audit.log"
  tail -n 20 "$v1_audit_dir/npm-audit.log"
  printf 'pip-audit exit=%s\nnpm audit exit=%s\nReceipts=%s\n' "$v1_pip_exit" "$v1_npm_exit" "$v1_audit_dir"
  [[ "$v1_pip_exit" -eq 0 && "$v1_npm_exit" -eq 0 ]]
)
```
