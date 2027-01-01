#!/usr/bin/env bash
set -euo pipefail
candidate=${1:?Pass the frozen implementation commit}
stage=$(mktemp -d /tmp/cf-original-npm.XXXXXX)
printf 'candidate=%s\nstage=%s\n' "$(git rev-parse "$candidate")" "$stage"
git -c core.autocrlf=false -c core.eol=lf archive "$candidate" \
    dependencies_v2/npm scripts_v2/install_audited_node.sh scripts_v2/zod_compat | tar -x -C "$stage"
cd "$stage"
bash scripts_v2/install_audited_node.sh
node node_modules/hardhat/dist/src/cli.js --version
