#!/usr/bin/env bash
set -euo pipefail
set -C

out=${1:?Pass a new receipt directory under baseline/v2-original-completion}
candidate=${2:?Pass the frozen implementation commit}
test "$(git rev-parse HEAD)" = "$candidate"
mkdir "$out"
out=$(realpath "$out")
printf '%s\n' "$candidate" > "$out/candidate.txt"

work=$(mktemp -d /tmp/cf-original-integrity.XXXXXX)
for variant in original corrected; do
    mkdir "$work/$variant"
    manifest=baseline/manifest.sha256
    if [[ "$variant" == corrected ]]; then
        manifest=baseline/v1-revised.sha256
    fi
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.safecrlf GIT_CONFIG_VALUE_0=false \
        node scripts_v2/prepare_ci.cjs "$work/$variant" "$variant"
    (cd "$work/$variant" && sha256sum -c "$OLDPWD/$manifest") > "$out/$variant.log"
    test "$(awk '/: OK$/ { count++ } END { print count }' "$out/$variant.log")" = 107
    printf '%s verified 107/107\n' "$variant"
done

mapfile -t protected < <(cut -c67- baseline/manifest.sha256 | tr -d '\r')
mapfile -t contracts < <(git ls-tree -r --name-only v2-V8-approved -- contracts_v2)
git diff --exit-code v2-V8-approved "$candidate" -- "${protected[@]}" "${contracts[@]}" \
    baseline/manifest.sha256 baseline/v1-revised.sha256 baseline/ci-editor
git diff --exit-code a1ab472 "$candidate" -- cf_v2/health dependencies_v2 package.json package-lock.json \
    requirements.txt baseline/linux-pip-freeze.txt
heartbeat=cf_v2/health/components.py
test "$(git rev-parse "v2-V8-approved:$heartbeat")" = cb6fc611262dabfcd2787784e64f27172b7671bf
test "$(git rev-parse "$candidate:$heartbeat")" = 7609fa8518c4caa3ad89724e3e5a2557b84cacb7
git diff --name-status v2-V8-approved "$candidate" -- "$heartbeat" > "$out/authorized-protected-diff.txt"
cat "$out/authorized-protected-diff.txt"

mkdir "$work/tree"
git -c core.autocrlf=false -c core.eol=lf archive "$candidate" | tar -x -C "$work/tree"
scanner=${CF_V3_GITLEAKS:-$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks}
bash scripts_v2/scan_secrets.sh "$scanner" git "$PWD" "$out/history"
bash scripts_v2/scan_secrets.sh "$scanner" dir "$work/tree" "$out/tree"
