#!/bin/bash
set -euo pipefail
set -C
repo='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
frozen=7161e50972baba8782f5753d200cbecba07d4cdd
scratch="$(mktemp -d /tmp/cf-v9-experimental.XXXXXX)"
cd "$repo"
git clone --quiet --shared --no-checkout --single-branch . "$scratch/history"
git -C "$scratch/history" update-ref --no-deref HEAD "$frozen"
git -C "$scratch/history" update-ref refs/heads/main "$frozen"
git -C "$scratch/history" update-ref refs/remotes/origin/main "$frozen"
mkdir "$scratch/tree"
git archive "$frozen" | tar -x -C "$scratch/tree"
scanner=/home/vishnu_prasad/chainforensics-v0-gate.9ShnPn/tools/gitleaks
test -x "$scanner"
printf 'frozen runtime tree: %s\n' "$(git rev-parse "$frozen^{tree}")"
printf 'security preflight on exact frozen runtime; not a final campaign\n'
rc=0
bash scripts_v2/scan_secrets.sh "$scanner" git "$scratch/history" "$out/history" || rc=1
bash scripts_v2/scan_secrets.sh "$scanner" dir "$scratch/tree" "$out/tree" || rc=1
exit "$rc"
