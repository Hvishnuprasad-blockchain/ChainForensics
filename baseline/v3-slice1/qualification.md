# Sprint V3 Slice 1 qualification

- Approval reference `v2-V2-approved` resolved to `731253ea2d434384ecd7d80eabfdd128da191ee1` in the verified Ubuntu distro. Kernel `6.18.33.2-microsoft-standard-WSL2`, Node `22.22.1`, Python `3.14.4`, pytest `9.2.0`, Web3 `8.0.0`.
- The existing contract artifact and npm installation were reused from `/tmp/cf-v2-ledger.SsVvqu`. `node scripts_v2/zod_compat/apply.cjs ~/chainforensics-zod-test.xtikvk --check` printed `Exact patched helper already present.`
- The first affected regression exited 0 with `151 passed, 1 warning in 9.82s`. It included the logging, flags, integration, canonical integrity and hashing rules modules plus the existing live ledger integration.
- The focused qualification exited 0 with `10 passed, 1 warning in 9.01s`. Logging module statement coverage was 139 of 145 statements (95.86%). The loopback integration deployed a fresh ledger for each strategy and reconciled the same three events in each stream. It observed five writer transactions and two roots in the Merkle stream and three writer transactions in each other stream.
- Both test runs reported the existing Starlette `httpx` deprecation warning.

```bash
cd '/mnt/d/project copy/ChainForensics' || exit $?
export CF_V2_CONTRACT_WORKSPACE=/tmp/cf-v2-ledger.SsVvqu
export COVERAGE_FILE=/tmp/cf-v3-logging.coverage
~/chainforensics-v1-baseline/.venv/bin/python -m pytest -q \
  tests_v2/test_logging_strategy.py integration_v2/test_local_ledger.py::test_all_logging_strategies_on_approved_ledger \
  --cov=cf_v2.logging_strategy --cov-fail-under=85 --cov-report=term-missing
```
