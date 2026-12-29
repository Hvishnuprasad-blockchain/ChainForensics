#!/usr/bin/env bash
set -euo pipefail
export TMPDIR=/var/tmp
candidate=f38c5159131520971188ec28c7e162e3c4c4f0ee
base="baseline/v7-qualification/$candidate"
out="$base/submit"
branch=v7-correlation-and-health
for phase in focused failures campaign reuse cumulative; do
  test "$(cat "$base/$phase/commit.txt")" = "$candidate"
  test "$(cat "$base/$phase/phase-status.txt")" = 0
done
test "$(git rev-parse HEAD)" = "$candidate"
test "$(cut -f1 "$out/frozen-ref.txt")" = 2e98ef9269c0ff17b063709c7c46073649060eb7
git ls-remote --exit-code origin "refs/heads/$branch" > "$out/submitted-ref.txt"
test "$(cut -f1 "$out/submitted-ref.txt")" = "$candidate"
cp -n "$out/phase-status.txt" "$out/phase-status-initial.txt"
if ! gh pr view "$branch" --json number,headRefOid,url > "$out/pr.json" 2> "$out/pr-view-recovery.log"; then
  body=$(mktemp /var/tmp/cf-v7-pr.XXXXXX)
  printf '%s\n' 'Adds evidence-based campaign correlation, independent monitoring health alerts, and authenticated security coverage.' > "$body"
  gh pr create --base main --head "$branch" --title 'Sprint V7 campaign correlation and monitoring health' --body-file "$body" > "$out/pr-create.log"
  gh pr view "$branch" --json number,headRefOid,url > "$out/pr.json"
fi
gh pr view "$branch" --json headRefOid --jq .headRefOid | cmp - "$out/commit.txt"
printf '%s\n' 0 > "$out/phase-status.txt"
cat "$out/pr.json"
