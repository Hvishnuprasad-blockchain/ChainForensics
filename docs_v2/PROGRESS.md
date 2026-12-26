# V2 sprint progress

| Sprint | Status |
| --- | --- |
| V0 | Slice 1 complete. Slices 2–3 and the V0 gate are pending. |
| V1 | Pending |
| V2 | Pending |
| V3 | Pending |
| V4 | Pending |
| V5 | Pending |
| V6 | Pending |
| V7 | Pending |
| V8 | Pending |
| V9 | Pending |
| V10 | Pending |
| V11 | Pending |
| V12 | Pending |
| V13 | Pending |
| V14 | Pending |
| V15 | Pending |

## V0 Slice 1

- **Done.** Verified the [WSL baseline evidence](../baseline/README.md#verified-ubuntu-wsl-2-baseline). Hardhat passed 7/7 and pytest passed 141/141 in 35.88 seconds. Both exited 0. Python coverage was 82.86% against an 80% threshold. All 107 protected checksums passed and the v1 diff was empty.
- **Next.** Begin Slice 2 in a separate session when instructed.
- **Blockers.** The WSL baseline passed. The evidence records one pytest-counted Starlette deprecation warning and eight SQLite resource warnings outside the summary.
