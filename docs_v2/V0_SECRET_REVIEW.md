# Frozen v1 secret scan review

Both scans reported the same nine locations. The Git report ties each to `2e98ef9269c0ff17b063709c7c46073649060eb7`. Each working source line matched the corresponding frozen Git line. The scanner ran successfully and reported findings in both modes.

| Frozen location | Scanner rule | Classification and evidence |
| --- | --- | --- |
| `docs/API_REFERENCE.md:300–304` | `curl-auth-header` | Documentation placeholder. The detected span ends at the sample header on the localhost detection request. |
| `docs/API_REFERENCE.md:317` | `curl-auth-header` | Documentation placeholder. The localhost incident list uses the same replacement text. |
| `docs/API_REFERENCE.md:320` | `curl-auth-header` | Documentation placeholder. The localhost incident filter example uses the same replacement text. |
| `docs/API_REFERENCE.md:324` | `curl-auth-header` | Documentation placeholder. The localhost metrics request uses the same replacement text. |
| `docs/API_REFERENCE.md:327` | `curl-auth-header` | Documentation placeholder. The localhost incident lookup uses the same replacement text. |
| `docs/SETUP.md:148` | `generic-api-key` | Public Hardhat test fixture. The line shows local node startup output. Both key and address matched account 0 derived from the installed Hardhat 3.18.0 development defaults. |
| `tests/test_sprint2_blockchain.py:105` | `generic-api-key` | Public Hardhat test fixture. The input validation fixture uses the same account 0 key and loopback RPC. |
| `tests/test_sprint2_blockchain.py:144` | `generic-api-key` | Public Hardhat test fixture. The retry and backoff test uses the same key and a failing loopback endpoint. |
| `tests/test_sprint2_blockchain.py:163` | `generic-api-key` | Public Hardhat test fixture. The transient retry test uses the same key and loopback RPC. |

No genuine credential was identified in these nine findings, so this review requires no rotation. Public development keys are unsuitable for non-test accounts. Any deployment that reused one must retire that account and transfer its funds and privileges to a fresh key.

[The review policy](../baseline/gitleaks-frozen-review.json) covers only the listed rule and exact line span on the matching frozen file digest. History also requires the exact frozen commit. Each location is accepted at most once per scan. Gitleaks still scans the full Git history and tracked tree. Both reports retain the reviewed matches and any unresolved findings. Changed files, changed spans, different history commits, and unmatched findings fail the security check.

The Ubuntu WSL recheck reported nine reviewed matches and zero unresolved findings in both [history](../baseline/v0-gate/recheck/gitleaks-history.findings.json) and [tree](../baseline/v0-gate/recheck/gitleaks-tree.findings.json). The scanner returned raw exit 23 to report the matches. Each review check exited 0 after verifying all matches against the frozen policy.
