#!/usr/bin/env bash
# Bounded smoke run against the already qualified local contract.
set -euo pipefail

test "$#" -eq 1
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
output="$(realpath -m -- "$1")"
python="${CF_V2_PYTHON:-$HOME/chainforensics-v1-baseline/.venv/bin/python}"
contract="${CF_V2_CONTRACT_WORKSPACE:?Set the compiled Sprint V2 contract workspace}"
mkdir -p -- "$output"
node scripts_v2/zod_compat/apply.cjs "$(dirname -- "$(realpath -- "$contract/node_modules")")" --check
"$python" -m scripts_v2.v3_sweep --workspace "$contract" --execution both --output "$output" \
  --first-seed 17 --seed-count 1 --events 8 --payload-bytes 128 --faults 12 --batch-sizes 1 5 \
  --flush-intervals-ms 10 50 --gas-price-gwei 20 | tee "$output/sweep.log"
"$python" -m scripts_v2.v3_report --sweep "$output" --output "$output/report"
