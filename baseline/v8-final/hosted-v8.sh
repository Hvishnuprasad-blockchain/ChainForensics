#!/usr/bin/env bash
# Submit and verify the controlled-validation candidate using the established PR workflow.
set -euo pipefail

phase=${1:?Pass submit, identify, verify-tree, snapshot or collect}
candidate=65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f
repository=Hvishnuprasad-blockchain/ChainForensics
branch=v8-controlled-validation
base="baseline/v8-final/$candidate"
out="$base/hosted"
mkdir -p "$out"

if [[ "$phase" == submit ]]; then
    mkdir -p "$out/submission"
    for lane in original corrected; do
        test "$(cat "$base/recheck-v2/$lane/commit.txt")" = "$candidate"
        test "$(cat "$base/recheck-v2/$lane/$lane-exit.txt")" = 0
    done
    test "$(git rev-parse "$candidate^{commit}")" = "$candidate"
    expected_frozen=2e98ef9269c0ff17b063709c7c46073649060eb7
    refs="$out/submission/remote-refs.txt"
    remote_git=(git -c credential.helper= -c 'credential.helper=!gh auth git-credential')
    "${remote_git[@]}" ls-remote --exit-code origin refs/heads/main refs/tags/v1-frozen "refs/heads/$branch" > "$refs"
    test "$(awk '$2 == "refs/tags/v1-frozen" { print $1 }' "$refs")" = "$expected_frozen"
    base_sha=$(awk '$2 == "refs/heads/main" { print $1 }' "$refs")
    test -n "$base_sha"
    git merge-base --is-ancestor "$base_sha" "$candidate"
    remote_head=$(awk -v ref="refs/heads/$branch" '$2 == ref { print $1 }' "$refs")
    if [[ -n "$remote_head" && "$remote_head" != "$candidate" ]]; then
        echo "Qualification branch already points to a different commit" >&2
        exit 1
    fi
    printf '%s\n' "$candidate" > "$out/submission/commit.txt"
    "${remote_git[@]}" push origin "$candidate:refs/heads/$branch" > "$out/submission/push.log" 2>&1

    gh pr list --repo "$repository" --state open --head "$branch" --base main \
        --json number,headRefOid,url > "$out/submission/open-prs.json"
    if [[ $(node -p "require('./$out/submission/open-prs.json').length") == 0 ]]; then
        body="$out/submission/pr-body.md"
        cat > "$body" <<'EOF'
## V8 controlled experimental milestone

- Adds ThreatScore v1, durable recovery verification, transactional confirmation and reconciliation, and fixture-only host-integrity scoring.
- Requests the established hosted checks for the locally qualified implementation commit `65d3ff364b948840fb8e9b7e7c83f37a92d2cf0f`.
- The owner limited this milestone to controlled experimental validation. Genuine operational validation is deferred to a separate gate. Operational activation remains disabled.
- The elapsed-budget suspension exception is recorded in the local evidence. Final approval remains with the owner.
EOF
        gh pr create --repo "$repository" --base main --head "$branch" \
            --title 'Sprint V8 controlled threat scoring and recovery qualification' --body-file "$body" \
            > "$out/submission/pr-create.log" 2>&1
    fi
    phase=identify
fi

if [[ "$phase" == identify ]]; then
    gh pr view "$branch" --repo "$repository" --json number,url,state,headRefOid,baseRefName \
        > "$out/submission/pr.json"
    number=$(node -p "require('./$out/submission/pr.json').number")
    gh api "repos/$repository/pulls/$number" \
        --jq '{head_sha: .head.sha, base_sha: .base.sha, merge_commit_sha, mergeable}' \
        > "$out/submission/pr-refs.json"
    base_sha=$(awk '$2 == "refs/heads/main" { print $1 }' "$out/submission/remote-refs.txt")
    node - "$candidate" "$base_sha" "$out/submission/pr.json" "$out/submission/pr-refs.json" <<'JS'
const assert = require('node:assert/strict');
const fs = require('node:fs');
const [head, base, file, refsFile] = process.argv.slice(2);
const pr = JSON.parse(fs.readFileSync(file, 'utf8'));
const refs = JSON.parse(fs.readFileSync(refsFile, 'utf8'));
assert.equal(pr.state, 'OPEN');
assert.equal(pr.headRefOid, head);
assert.equal(pr.baseRefName, 'main');
assert.equal(refs.head_sha, head);
assert.equal(refs.base_sha, base);
console.log(pr.url);
JS
    exit
fi

if [[ "$phase" == verify-tree ]]; then
    number=$(node -p "require('./$out/submission/pr.json').number")
    gh api "repos/$repository/pulls/$number" \
        --jq '{head_sha: .head.sha, base_sha: .base.sha, merge_commit_sha, mergeable}' \
        > "$out/verified-pr-refs.json"
    head=$(node -p "require('./$out/verified-pr-refs.json').head_sha")
    merge=$(node -p "require('./$out/verified-pr-refs.json').merge_commit_sha")
    test "$head" = "$candidate"
    tree=$(git rev-parse "$candidate^{tree}")
    merge_tree=$(gh api "repos/$repository/git/commits/$merge" --jq '.tree.sha')
    test "$tree" = "$merge_tree"
    printf 'Candidate %s\nCandidate tree %s\nPR merge commit %s\nPR merge tree %s\n' \
        "$candidate" "$tree" "$merge" "$merge_tree" | tee "$out/tree-verification.txt"
    exit
fi

if [[ "$phase" == collect ]]; then
    snapshot=${2:?Pass a successful snapshot directory name}
    [[ "$snapshot" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]
    receipt="$out/$snapshot"
    node - "$receipt/check-rollup.json" <<'JS' > "$receipt/run-ids.txt"
const fs = require('node:fs');
const checkRollup = JSON.parse(fs.readFileSync(process.argv[2], 'utf8')).statusCheckRollup;
const ids = checkRollup.map(check => check.detailsUrl?.match(/\/actions\/runs\/(\d+)\/job\//)?.[1]).filter(Boolean);
console.log([...new Set(ids)].join('\n'));
JS
    merge=$(node -p "require('./$out/verified-pr-refs.json').merge_commit_sha")
    while read -r run; do
        [[ "$run" =~ ^[0-9]+$ ]]
        gh api "repos/$repository/actions/runs/$run" \
            --jq '{id, name, event, head_sha, head_branch, status, conclusion, run_attempt, html_url}' \
            > "$receipt/run-$run.json"
        gh api "repos/$repository/actions/runs/$run/artifacts" \
            --jq '[.artifacts[] | {id, name, size_in_bytes, expired}]' > "$receipt/artifacts-$run.json"
        node - "$candidate" "$merge" "$receipt/run-$run.json" <<'JS'
const assert = require('node:assert/strict');
const fs = require('node:fs');
const [head, merge, file] = process.argv.slice(2);
const run = JSON.parse(fs.readFileSync(file, 'utf8'));
assert.ok([head, merge].includes(run.head_sha), 'Unexpected workflow SHA');
assert.equal(run.event, 'pull_request');
assert.equal(run.status, 'completed');
assert.equal(run.conclusion, 'success');
console.log(`${run.name} ${run.id} attempt ${run.run_attempt} ${run.head_sha} ${run.conclusion}`);
JS
    done < "$receipt/run-ids.txt"
    exit
fi

[[ "$phase" == snapshot ]]
stamp=$(date -u +%Y%m%dT%H%M%SZ)
receipt="$out/$stamp"
mkdir "$receipt"
gh pr view "$branch" --repo "$repository" \
    --json number,url,state,headRefOid,baseRefName,statusCheckRollup > "$receipt/check-rollup.json"
node - "$candidate" "$receipt/check-rollup.json" <<'JS' | tee "$receipt/status.txt"
const assert = require('node:assert/strict');
const fs = require('node:fs');
const [head, file] = process.argv.slice(2);
const pr = JSON.parse(fs.readFileSync(file, 'utf8'));
assert.equal(pr.state, 'OPEN');
assert.equal(pr.headRefOid, head);
const required = ['Lint (flake8)', 'regression', 'coverage-and-dependencies', 'Smart Contract Tests (Hardhat)',
    'security', 'Full Test Suite + Coverage', 'integrity'];
console.log(`${pr.url} ${pr.headRefOid}`);
for (const name of required) {
    const matches = pr.statusCheckRollup.filter(item => item.name === name);
    const check = matches.at(-1);
    console.log(`${name} ${check?.status ?? 'MISSING'} ${check?.conclusion || 'PENDING'} ${check?.detailsUrl ?? ''}`);
    if (matches.length !== 1 || check?.status !== 'COMPLETED' || check.conclusion !== 'SUCCESS') process.exitCode = 1;
}
JS
