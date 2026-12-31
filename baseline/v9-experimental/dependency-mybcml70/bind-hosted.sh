#!/bin/bash
set -euo pipefail
set -C
out="$(cd "$(dirname "$0")" && pwd)"
repo=Hvishnuprasad-blockchain/ChainForensics
candidate=71b8e773850bf46aed05ee7a949400e0dd1a217f
expected=cb174173e8ebb76c8b14616ffd3c1480fa84c9e8
gh api "repos/$repo/pulls/9" --jq '{number,head:.head.sha,base:.base.sha,merge:.merge_commit_sha,draft,url:.html_url}' >"$out/successor-binding.json"
merge="$(node -p 'require(process.argv[1]).merge' "$out/successor-binding.json")"
gh api "repos/$repo/git/commits/$merge" --jq '{sha,tree:.tree.sha,parents:[.parents[].sha]}' >"$out/successor-merge.json"
node -e 'const assert=require("node:assert/strict");const [p,t,sha,tree]=process.argv.slice(1);assert.equal(require(p).head,sha);assert.equal(require(t).tree,tree);assert(require(t).parents.includes(sha));console.log("Hosted head and merge tree verified",sha,tree);' "$out/successor-binding.json" "$out/successor-merge.json" "$candidate" "$expected"
gh run list --repo "$repo" --commit "$candidate" --event pull_request --json databaseId,headSha,status,conclusion,name,url --limit 20 >"$out/successor-runs-initial.json"
cat "$out/successor-runs-initial.json"
