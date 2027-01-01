#!/bin/bash
set -euo pipefail
set -C
out="$(cd "$(dirname "$0")" && pwd)"
candidate=a1ab472b17c9a77f51ccfc05c30efbe2a19b32f0
tree=5ab26faeed4d714068a3a036b5d3431e32c730a3
repo=Hvishnuprasad-blockchain/ChainForensics
gh api "repos/$repo/pulls/9" --jq '{number,head:.head.sha,base:.base.sha,merge:.merge_commit_sha,draft,url:.html_url}' >"$out/hosted-binding.json"
merge="$(node -p 'require(process.argv[1]).merge' "$out/hosted-binding.json")"
gh api "repos/$repo/git/commits/$merge" --jq '{sha,tree:.tree.sha,parents:[.parents[].sha]}' >"$out/hosted-merge.json"
node -e 'const a=require("node:assert/strict"); const [pr,merge,sha,tree]=process.argv.slice(1); a.equal(require(pr).head,sha); a.equal(require(merge).tree,tree); a(require(merge).parents.includes(sha));' "$out/hosted-binding.json" "$out/hosted-merge.json" "$candidate" "$tree"
gh run list --repo "$repo" --commit "$candidate" --event pull_request --json databaseId,headSha,status,conclusion,name,url --limit 20 >"$out/hosted-runs-initial.json"
cat "$out/hosted-runs-initial.json"
