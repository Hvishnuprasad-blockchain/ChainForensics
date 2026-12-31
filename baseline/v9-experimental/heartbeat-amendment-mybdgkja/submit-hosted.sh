#!/bin/bash
set -euo pipefail
set -C
root='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
cd "$root"
candidate=a1ab472b17c9a77f51ccfc05c30efbe2a19b32f0
repo=Hvishnuprasad-blockchain/ChainForensics
for gate in protected-before cumulative protected-after; do test "$(cat "$out/$gate/exit.txt")" = 0; done
test "$(cat "$out/npm-audit.exit")" = 0
test "$(git rev-parse HEAD)" = "$candidate"
exec >"$out/hosted-submit.log" 2>&1
date -Ins
trap 'status=$?; printf "finished=%s exit=%s\n" "$(date -Ins)" "$status"' EXIT
git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin "$candidate:refs/heads/v9-controlled-experimental"
gh api "repos/$repo/pulls/9" --jq '{number,head:.head.sha,base:.base.sha,merge:.merge_commit_sha,draft,url:.html_url}' >"$out/pr.json"
node -e 'const p=require(process.argv[1]);if(p.head!==process.argv[2]||!p.draft)process.exit(1);console.log(p.url);' "$out/pr.json" "$candidate"
