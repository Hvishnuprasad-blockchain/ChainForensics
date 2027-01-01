#!/bin/bash
set -euo pipefail
set -C
out="$(cd "$(dirname "$0")" && pwd)"
repo=Hvishnuprasad-blockchain/ChainForensics
candidate=397ea93df5615821d166f1a3427d9141e1d82a9c
gh api "repos/$repo/pulls/9" --jq '{number,head:.head.sha,base:.base.sha,merge:.merge_commit_sha,draft,url:.html_url}' >"$out/hosted-binding.json"
merge="$(node -p 'require(process.argv[1]).merge' "$out/hosted-binding.json")"
gh api "repos/$repo/git/commits/$merge" --jq '{sha,tree:.tree.sha,parents:[.parents[].sha]}' >"$out/hosted-merge.json"
for id in 52935787317 52935787120 52935787066 52935787156; do
    gh api "repos/$repo/actions/runs/$id" --jq '{id,head_sha,status,conclusion,run_attempt,html_url}' >"$out/run-$id.json"
done
date -Ins
cat "$out/hosted-binding.json" "$out/hosted-merge.json"
