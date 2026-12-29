# Sprint V3 local qualification

- Candidate `d71ab6a2e4ccef5fa425010b57750bc75f1942b7`. Both cumulative lanes and all local qualification commands exited 0. The protected paths and manifest files match the V1 approval commit.
- The initial run on `c7c456e` had two test failures in each lane. The archive lacked Git metadata for the sweep's resume test, and the ledger integration test referenced a deployment variable moved into the setup helper. The two corrected focused tests passed in 8.38 seconds. [Initial exit codes](../v3-gate/exit-codes.txt).
- The existing scanner reviewed nine authorized matches in Git history and nine in the committed file archive, with zero unresolved findings in either scan. [Exit codes](exit-codes.txt) · [History](history.status.txt) · [Tree](tree.status.txt).
- Existing system PyYAML parsed `.github/workflows/v2.yml`, and Bash syntax passed for its run steps and both new shell entry points. Regenerating the saved smoke figures and both smoke and hash CSV tables and comparing their directories with `diff -qr` exited 0.
- The audit and hosted workflows are pending for Sprint V3. The local commands use the approved WSL2 toolchain and existing Python overlay without dependency installation.

```bash
cd '/mnt/d/project copy/ChainForensics' || exit $?
export CF_V2_CONTRACT_WORKSPACE=/tmp/cf-v2-ledger.SsVvqu
export CF_V3_GITLEAKS="$HOME/chainforensics-v0-gate.9ShnPn/tools/gitleaks"
export PYTHONPATH=/tmp/cf-v2-slice1.zLXTZj/test-dependencies
out="$PWD/baseline/v3-gate-replay"
bash scripts_v2/qualify_v3_local.sh "$out"
rc=$?
printf 'Qualification exit %s. Receipts %s\n' "$rc" "$out"
exit "$rc"
```
