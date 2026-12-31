#!/usr/bin/env bash
set -euo pipefail
candidate=f38c5159131520971188ec28c7e162e3c4c4f0ee
out="baseline/v7-qualification/$candidate/cumulative"
test "$(git rev-parse HEAD)" = "$candidate"
test "$(cat "$out/cumulative/commit.txt")" = "$candidate"
diff -u <(printf '%s\n' original=0 corrected=0) "$out/cumulative/exit-codes.txt"
test "$(cat "$out/phase-status.txt")" = 2
cp -n "$out/phase-status.txt" "$out/phase-status-initial.txt"
test "$(node --version)" = v22.22.1
export TMPDIR=/var/tmp
scratch=$(mktemp -d /var/tmp/cf-v7-scan.XXXXXX)
git -c core.autocrlf=false archive "$candidate" | tar -x -C "$scratch"
scanner="$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks"
bash scripts_v2/scan_secrets.sh "$scanner" git "$PWD" "$out/history"
bash scripts_v2/scan_secrets.sh "$scanner" dir "$scratch" "$out/tree"
mapfile -t protected < <(git show "$candidate:baseline/v1-revised.sha256" | cut -c67-)
test "${#protected[@]}" -eq 107
node scripts_v2/zod_compat/apply.cjs "$(dirname "$(realpath /tmp/cf-v2-ledger.SsVvqu/node_modules)")" --check > "$out/protected-after.log"
git -c core.safecrlf=false diff --exit-code v2-V1-approved "$candidate" -- baseline/manifest.sha256 baseline/v1-revised.sha256 "${protected[@]}" >> "$out/protected-after.log"
printf '%s\n' 'Recovered both zero-exit regression lanes, then completed the scans using /var/tmp.' > "$out/recovered-phase.txt"
printf '%s\n' protected_before=0 regression=0 history=0 tree=0 protected_after=0 > "$out/exit-codes.txt"
printf '%s\n' 0 > "$out/phase-status.txt"
