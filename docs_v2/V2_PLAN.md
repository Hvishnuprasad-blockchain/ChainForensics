# ChainForensics V2 implementation plan

Complete sprints in order from V0 through V15. V0 freezes and records v1, establishes flags and regression checks, and gates CI. Each later sprint follows the approved roadmap, enables only its own functionality, records evidence, and waits for gate approval before the next sprint. V2 activates the HashProvider rule. V14 may use `demo_profile.env` when its roadmap calls for it.

| Flags | Default | Allowed values |
| --- | --- | --- |
| `V2_HASH_ALGO` | `sha512` | `sha512`, `sha256`, `sha3_256`, `keccak256`, `sha512_256` |
| `V2_DUAL_HASH`, `V2_HASH_CHAIN`, `V2_MERKLE` | `off` | `off`, `on` |
| `V2_LOGGING_MODE` | `off` | `off`, `synchronous`, `time_batched`, `size_batched`, `merkle_batched`, `on` (alias for `synchronous`) |
| `V2_GATEWAY` | `off` | `off`, `monitor`, `enforce`. Use `monitor` when first enabling the protected launcher. Both enabled modes require authentication and resource controls. |
| `V2_TX_FIREWALL` | `off` | `off`, `monitor`, `enforce` |
| `V2_LIVE_MONITOR`, `V2_RPC_MONITOR`, `V2_ALERTS`, `V2_THREAT_SCORE`, `V2_MULTICHECK_VERIFY` | `off` | `off`, `on` |
| `V2_CORRELATION`, `V2_HEALTH` | `off` | `off`, `on`. V7 uses the authenticated gateway and synchronous V2 evidence. Correlation also requires V5 alerts. |
| `V2_WALLET_WATCH` | `off` | `off`, `on`. V6 requires the protected V4 launcher, V5 alerts and explicit chain and wallet configuration. [Operations](V6_WALLET_OPERATIONS.md) |
| `V2_GUARDIAN`, `V2_HOST_INTEGRITY`, `V2_ASSISTANT` | `off` | `off`, `on` |
| `V2_OS_FIREWALL` | `off` | `off`, `dry_run`, `enforce` |
| `V2_EGRESS` | `off` | `off`, `monitor`, `dry_run`, `enforce` |

V5 uses `V2_LIVE_MONITOR`, `V2_RPC_MONITOR` and `V2_ALERTS` with the protected gateway launcher. [Monitoring operations](V5_MONITORING.md)

For rollback, clear the sprint's flags or set them to `off`, restore `V2_HASH_ALGO=sha512` if changed, and restart the previous approved release. Use only the tested rollback for that sprint's additive database migration. Run the frozen-file, golden API, and cumulative checks after the rollback. The `v1-frozen` tag identifies the v1 recovery point.
