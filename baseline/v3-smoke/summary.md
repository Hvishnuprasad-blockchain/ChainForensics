# Sprint V3 bounded smoke receipt

- Source commit `e591c88`. Ubuntu WSL2, Node 22.22.1, Hardhat 3.18.0, verified Zod patch and the existing Python test environment.
- Seed 17. Steady and bursty workloads, eight events with a 128-byte payload, 12 scheduled replica faults per run, batch sizes 1 and 5, flush intervals 10 and 50 ms, and a 20 gwei cost scenario.
- All 30 configurations completed, including 14 measured local-chain runs and 16 deterministic simulations. The process exited 0 and generated six report CSVs and 12 SVG figures. One seed supplies no confidence interval.
- Measured Synchronous averaged 319.66 ms for steady and 306.04 ms for bursty input. Measured MerkleBatched at size 5 averaged 509.14 and 459.35 ms. All eight events committed in each case. Gas per event was 79,371.5 for Synchronous and 102,744.5 for MerkleBatched at size 5. The latter recorded eight member transactions and two roots, including the partial final batch.
- [Plan](plan.json), [status](sweep-status.json), [console receipt](sweep.log), [run metrics](report/runs.csv), [statistics and sample counts](report/statistics.csv), [Pareto classification](report/pareto.csv).
