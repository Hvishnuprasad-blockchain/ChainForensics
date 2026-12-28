# V0 Slice 2 checks on Ubuntu WSL 2

The [recorded WSL run](../baseline/v0-slice2.log) passed 54 tests in 3.10 seconds with exit 0. Pytest reported 99% V2 coverage, 100% flag coverage, and one intentional hashing-rule skip. It also logged passing checks for the golden response, v1-to-v2 import, and protected byte mutations. Each mutation test rechecks its restored input.

The [captured golden fixture](../baseline/v1-api-golden.json) has SHA-256 `4bf5b97e1139cc28b853097cbcf5802f8fd5b3c47846b2b6a1d742eddc4b17ad` and contains ten cases spanning 200, 201, 401, 404, and 422 responses.

Use the existing Linux baseline workspace and virtual environment. These commands copy only Slice 2 additions into the verified workspace. The initial golden capture checks all 107 frozen files before contacting the local in-process API. The three tripwire tests mutate files under pytest's temporary directory, require the corresponding guard to reject the mutation, and restore the file before rechecking.

```bash
set -euo pipefail
source_repo='/mnt/d/project copy/ChainForensics'
workspace="$HOME/chainforensics-v1-baseline"
cp -R -- "$source_repo/cf_v2" "$source_repo/tests_v2" "$workspace/"
cd "$workspace"
sha256sum --quiet --check baseline/manifest.sha256
if [[ ! -f baseline/v1-api-golden.json ]]; then
    .venv/bin/python -m tests_v2.golden --record
fi
set +e
.venv/bin/python -m pytest tests_v2 -v -ra --cov=cf_v2 --cov-report=term 2>&1 |
    tee baseline/v0-slice2.log
slice2_exit=${PIPESTATUS[0]}
set -e
printf 'Slice 2 pytest exit code = %s\n' "$slice2_exit" | tee -a baseline/v0-slice2.log
sha256sum --quiet --check baseline/manifest.sha256
cp -- baseline/v0-slice2.log "$source_repo/baseline/"
if [[ "$slice2_exit" -eq 0 ]]; then
    cp -- baseline/v1-api-golden.json "$source_repo/baseline/"
fi
tail -n 20 baseline/v0-slice2.log
```

The hashing-rule stub intentionally skips in V0. A nonzero pytest result, missing golden file, or a failing tripwire blocks the Slice 2 commit.
