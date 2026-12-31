#!/bin/bash
set -euo pipefail
set -C
root='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
cd "$root"
candidate=71b8e773850bf46aed05ee7a949400e0dd1a217f
branch=v9-controlled-experimental
repo=Hvishnuprasad-blockchain/ChainForensics
exec >"$out/hosted-submit.log" 2>&1
date -Ins
trap 'status=$?; printf "finished=%s exit=%s\n" "$(date -Ins)" "$status"' EXIT
test "$(git rev-parse HEAD)" = "$candidate"
git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin "$candidate:refs/heads/$branch"
gh api "repos/$repo/pulls/9" --jq '{number,head:.head.sha,base:.base.sha,merge:.merge_commit_sha,draft,url:.html_url}' >"$out/pr-successor.json"
cat "$out/pr-successor.json"
