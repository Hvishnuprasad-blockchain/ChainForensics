# One registered matched attempt

Harness commit 62155508ea54a046737361e8e2c2fb211b305fd3.
Runtime candidate ab55ea366aa6ec9864626e6ba63b9369646da3ed.
Runtime, contract, workflow and dependency inputs match the qualified candidate.

Run the retained matched test once at concurrency 1. The registered test uses five alternating repetitions, 50 warmups and 400 timed requests per arm, the original request mix, concurrency and timeouts, and the existing 2 CPU and 4 GiB envelope. The accounting snapshot follows the timed requests and queue drain, before waiting on anchor finality. The original failed campaign stays under qualification-ab55ea3.

The retained runner measures direct, monitor, simulation and anchoring. The original enforce-specific matched arm requires a separate gate and cannot receive credit from this runner. Concurrency 8 requires all applicable concurrency-1 gates.

AC online at 2027-01-01T17:29:27.5029144+00:00.
