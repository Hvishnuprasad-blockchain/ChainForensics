#!/bin/bash
set -euo pipefail
set -C
repo='/mnt/d/project copy/ChainForensics'
out="$(cd "$(dirname "$0")" && pwd)"
frozen=7161e50972baba8782f5753d200cbecba07d4cdd
tree="$(mktemp -d /tmp/cf-v9-lf-tree.XXXXXX)"
cd "$repo"
git -c core.autocrlf=false -c core.eol=lf archive "$frozen" | tar -x -C "$tree"
node -e 'const p=require("./baseline/gitleaks-frozen-review.json"); const fs=require("node:fs"), c=require("node:crypto"), path=require("node:path"); for (const [name, entry] of Object.entries(p.files)) {const actual=c.createHash("sha256").update(fs.readFileSync(path.join(process.argv[1],name))).digest("hex"); console.log(name, actual===entry.sha256?"exact pinned bytes":"byte mismatch"); if(actual!==entry.sha256)process.exitCode=1;}' "$tree"
bash scripts_v2/scan_secrets.sh /home/vishnu_prasad/chainforensics-v0-gate.9ShnPn/tools/gitleaks dir "$tree" "$out/tree-lf"
