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

### npm recheck and decision

The [npm audit JSON](../baseline/v1-audit/recheck.8SyqTp/npm-audit.json) and [exit codes](../baseline/v1-audit/recheck.8SyqTp/exit-codes.txt) cover the checked-in V2 npm lock. Installation passed, the loopback transport test passed 1/1, and Hardhat passed 7/7. The audit exited 1 with 8 low, 4 moderate, 13 high, and 0 critical findings. Following the JSON `via` links traces all 13 high findings to **GHSA-mrhx-c7xc-m3w5**, the direct advisory on Zod. The other 12 high entries reflect the Hardhat packages listed above. Undici and ws no longer have high findings in this report.

**Compatible releases.** The installed Zod `3.25.76` is the latest 3.x in the inspected npm metadata. The patched releases found are `4.6.6` and `4.6.7`. Every inspected stable same-major update for a direct Zod consumer still declares `^3.23.8`, including Hardhat `3.25.0`, hardhat-zod-utils `3.0.9`, and the ethers, keystore, mocha, typechain, and verify plugins. Toolbox `4.0.0` is the latest cached version in its major. No compatible patch was found in the inspected metadata.

**Live registry confirmation, December 28, 2026.** The operator reported that Hardhat `3.25.0` and the latest relevant plugins still require Zod `^3.23.8` and that `3.25.76` remains the latest Zod 3 release. This is the operator's summary of the live check. The raw registry transcript was not supplied. The [audit JSON](../baseline/v1-audit/recheck.8SyqTp/npm-audit.json) remains the receipt for the installed lock.

**Exposure.** The advisory concerns process memory exhaustion when an affected constrained-collection validator receives oversized input. The installed Hardhat code imports Zod for Solidity configuration and network-manager type validation. The audited stack is used for development and regression. The verified setup uses local fixtures and loopback Hardhat RPC. The V2 Python service has no direct Zod dependency. Review of these paths did not establish that an untrusted input reaches an affected validator, so exploitability in the current setup remains unverified. Hardhat runs with the privileges of the operator or CI job.

| Option | Decision and compatibility risk |
| --- | --- |
| Supported upstream fix | Keep the gate open and adopt a supported Hardhat/plugin release that accepts patched Zod, or a vendor Zod 3 backport covered by an updated advisory. Re-audit and rerun the targeted regression after updating the V2 lock. |
| Toolchain migration | Seek explicit approval before migrating to a supported patched toolchain. A Zod 4 override violates the installed consumers' declared ranges. The audit's Hardhat 2.30.0 proposal is a major downgrade and risks breaking the Hardhat 3 ESM configuration and toolbox integration. |
| Temporary release exception | Submit the exact lock and Zod version, GHSA ID and aliases, severity, reachability assessment, compensating controls, fix owner, and UTC expiry. The repository owner must explicitly approve the exception before a release decision. CI keeps reporting the finding and failing at the high threshold. |

For a future lock change, run this block in Ubuntu WSL2. The script captures a fresh npm audit and runs the targeted regression against the changed lock in an isolated environment.

```bash
cd '/mnt/d/project copy/ChainForensics' && bash scripts_v2/recheck_npm_wsl.sh
```

### Zod 4 override compatibility result

The isolated Hardhat `3.18.0` / Zod `4.6.6` override had an operator-reported experimental npm audit exit of 0 with no high or critical findings. The unchanged configuration compiled the contract with solc `0.8.19`. The frozen Hardhat tests passed 7/7, transport passed 1/1, and all 107 frozen checksums matched before and after. [Compatibility receipts](../baseline/v1-audit/zod-compat.J49UIh/exit-codes.txt).

The Zod runtime checks passed 2/3. Package resolution and valid localhost configuration passed. Invalid input raised a `TypeError` instead of returning a field-level issue. The installed `@nomicfoundation/hardhat-zod-utils` calls `result.error.errors.map(...)`, and the error result under Zod 4 leaves `errors` undefined. The override fails runtime qualification. Approval patch generation was skipped, and the checked-in lock remains unchanged. [Runtime failure](../baseline/v1-audit/zod-compat.J49UIh/zod_runtime.log).

### Qualified patch adopted

The owner authorized the exact audited Zod 4.6.6 lock and its compatibility patch after the local re-gate passed. The patch reads the Zod issues array and retains the custom diagnostic for forbidden fields. The [replay guard](../scripts_v2/zod_compat/apply.cjs) verifies the lock and installed helper digests against the [registry provenance](../scripts_v2/zod_compat/provenance.json) before applying the two changes. The additive CI regression workflow installs this audited lock and applies the guard before executing Hardhat. The frozen V1 lock and legacy workflow remain preserved.

Both compatibility suites passed, including invalid input, and the adopted lock's npm audit reported zero high or critical findings. The [local re-gate receipts](../baseline/v1-audit/v1-final-regate.fKbgsb/gate-end.log) cover the qualified candidate. The V1 gate remains open pending required hosted CI evidence and explicit sprint approval.
