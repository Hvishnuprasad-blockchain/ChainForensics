# V6 gate report

**SPRINT V6 NOT READY**

- **Scope.** Slices 1 through 4 add a confirmation-pinned watcher, ledger and operator rules, registered user policy, and a suspected address-poisoning heuristic. The default-off flag uses the existing V4 gateway and V5 alerts.
- **State and recovery.** Chain ID and genesis identify each checkpoint. Block hash, policy, detector state and outbox commit together. Bounded canonical replay appends evidence corrections and retains original records. The V2 SHA-512 evidence pipeline and V5 alert membership deduplicate delivery retries.
- **Contract and operator coverage.** Caller roles, mined outcomes, writer grants and revocations, full-width confirmed head comparison, authorized queue reconciliation, unexpected balance drops and low-gas crossings.
- **User coverage.** Native and configured token outflows, ERC-20 and NFT approvals, user denylist interactions, drain patterns, and unsolicited lookalike dust. Exact address matches do not qualify.
- **Coverage and limitations.** See the supported RPC observations, unsupported mechanisms, reorg boundary, false-positive tradeoffs and configuration details. [Wallet operations](V6_WALLET_OPERATIONS.md).
- **Qualification.** Exact-commit focused, cumulative, Hardhat, audit and secret scan receipts are pending.
- **Submission.** No V6 PR or hosted result is recorded yet.
- **Remaining work.** Complete all exact-commit gates, verify hosted checks and record the receipts before declaring READY. Explicit owner approval is required before creating an approval tag.
