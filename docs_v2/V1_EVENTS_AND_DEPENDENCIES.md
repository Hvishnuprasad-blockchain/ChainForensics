# V1 security events and dependency audits

Use `cf_v2.security_event.SecurityEvent.model_validate(data)` or `model_validate_json(data)` at a v2 input boundary. The schema requires all ten fields, including a nullable `incident_ref`, and normalizes offset-aware timestamps to UTC. Entities have a `kind` and a bounded `value`. Confidence is a finite number from 0 to 1. Details currently allow only source and destination ports. Add new details as explicitly typed fields after reviewing them for disclosure risk.

`adapt_v1_event(event, incident_ref=...)` imports dictionaries from the frozen v1 forensic event builder. The v1 flow ID becomes the event ID, the original timestamp supplies the UTC time, and the source IP supplies the entity. The caller can supply an existing incident reference. The adapter uses a V1 mapping for severity and stage and assigns `unknown` severity and `none` stage to an unmapped label. The adapter copies only validated event fields and two optional ports. Raw features, destination addresses, and other metadata stay in the v1 record. Use the returned event in a future flagged consumer. V1 adds no active consumer.

## Locks

- `dependencies_v2/requirements-linux.lock` pins Pydantic and its full runtime dependency closure for CPython 3.14 on Ubuntu x86-64, with wheel hashes from the verified V0 install report. The WSL verification reuses the installed versions. The frozen V0 environment supplies the v1 application and pytest dependencies for cumulative regression.
- `dependencies_v2/npm/package-lock.json` pins the shared Hardhat toolchain used for v2 regression. The frozen npm lock supplied the initial resolution. The V2 remediation updates the affected transport libraries using cached npm registry metadata. The Windows-only EDR binary remains an optional platform dependency in this WSL2 and CI lock.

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

## V1 npm audit remediation

The initial receipts report no Python findings and 28 npm findings, including 16 high and zero critical. npm reports both direct advisories and findings propagated through dependent packages, so the high count includes packages affected through the same underlying advisory. The supplied receipts are in `baseline/v1-audit/`.

| High-severity chain | V2 lock action and security impact |
| --- | --- |
| Hardhat utilities → Undici | Resolved `7.30.0` to `7.30.5` within the declared `^7.29.0` range. The report lists denial of service, integrity and certificate validation failures, and cross-user disclosure through affected HTTP client paths. |
| Hardhat → ws and ethers → ws | Resolved both prior ws copies (`8.22.0` and `8.21.0`) to one `8.23.1` within Hardhat's `^8.21.1` range. Updated ethers from `6.17.0` to `6.18.0`, which declares `ws@8.23.1`, and pinned ethers directly because the local deployment script imports it. The report identifies memory exhaustion in the WebSocket client. |
| Hardhat and its plugins → Zod, directly and through hardhat-zod-utils | Zod `3.25.76` remains in the audit's affected range below `4.6.6` (GHSA-mrhx-c7xc-m3w5). Affected validation paths can exhaust process memory. The lock's consumers declare `^3.23.8`. Cached metadata for Hardhat `3.25.0` and hardhat-zod-utils `3.0.9` still declares Zod 3. The audit suggests Hardhat `2.30.0`, a major downgrade. No compatible fix was verified for this chain. |

The Zod chain reaches Hardhat and its ethers, ethers-chai-matchers, ignition, ignition-ethers, keystore, mocha, network-helpers, typechain, verify, and toolbox packages. Any exception request under the policy above must identify the Zod advisory, the reachable validation inputs and affected workflows, the protections for those workflows, and a named owner for reviewing an upstream fix. The high-severity CI threshold stays in effect. The original Python audit remains valid because the Python lock is unchanged.

### Pending npm recheck and regression

The offline lock update succeeded. The offline install stopped because the cache lacked the new `ws@8.23.1` tarball. Run the following in Ubuntu WSL2 to obtain real npm audit and regression receipts. The script audits the remediated lock and installs it into a temporary Linux directory for a loopback transport test and the existing Hardhat suite with the changed dependencies. It uses the verified V0 artifacts and saves the full JSON report, exact tested lock, and exit codes in a new sibling directory under `baseline/v1-audit/`.

```bash
cd '/mnt/d/project copy/ChainForensics' && bash scripts_v2/recheck_npm_wsl.sh
```
