# First executable focused Slice 5 run

Preserved excerpt from the original tool receipt. The later expanded run accidentally reused the log path, so this document is a summary of the earlier output rather than the original raw file.

- 103 passed, 1 failed, 1 warning in 37.38 s. Exit 1.
- Read-only loopback anchor overhead with 40 samples per arm had median 0.361 ms, p95 16.298 ms, p99 18.198 ms and maximum 18.198 ms, with zero errors. The p95 exceeded the 15 ms bound.
- Five local finality samples at one decision per second and one-second blocks had median 3.127 s, p95 3.180 s, p99 3.180 s and maximum 3.180 s, with zero errors.
- 364 of 401 core statements were covered. The 16-way approval fixture reported one consumption, 15 replay rejections and zero admission gaps.
