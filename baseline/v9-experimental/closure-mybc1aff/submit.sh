#!/bin/bash
set -euo pipefail
set -C
root='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
cd "$root"
candidate=397ea93df5615821d166f1a3427d9141e1d82a9c
branch=v9-controlled-experimental
repo=Hvishnuprasad-blockchain/ChainForensics
test "$(git rev-parse 397ea93)" = "$candidate"
git ls-remote --heads origin "refs/heads/$branch" >"$out/remote-before.txt"
if [[ -s "$out/remote-before.txt" ]]; then
    test "$(cut -f1 "$out/remote-before.txt")" = "$candidate"
else
    git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin "$candidate:refs/heads/$branch" >"$out/push.log" 2>&1
fi
gh pr list --repo "$repo" --head "$branch" --state open --json number,headRefOid,url >"$out/pr-before.json"
if [[ "$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1])).length' "$out/pr-before.json")" == 0 ]]; then
    gh pr create --repo "$repo" --base main --head "$branch" --draft --title 'V9 controlled experimental hosted qualification' --body-file "$out/pr-body.md" >"$out/pr-create.log" 2>&1
fi
gh pr view "$branch" --repo "$repo" --json number,headRefOid,url,baseRefOid,mergeStateStatus,isDraft >"$out/pr.json"
test "$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1])).headRefOid' "$out/pr.json")" = "$candidate"
cat "$out/pr.json"
