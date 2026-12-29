"""Run cumulative V0 checks and print one summary table."""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
HARDHAT = ("node", str(ROOT / "node_modules/hardhat/dist/src/cli.js"))
PYTHON = (sys.executable, "-m")
TIMEOUT = 110
INTEGRATION_TIMEOUT = 300


@dataclass
class Result:
    suite: str
    exit_code: int | None = None


def run(result: Result, command: tuple[str, ...], log: Path, env: dict[str, str], *, timeout: int = TIMEOUT) -> bool:
    with log.open("w", encoding="utf-8") as output:
        try:
            completed = subprocess.run(command, cwd=ROOT, env=env, stdout=output,
                                       stderr=subprocess.STDOUT, timeout=timeout)
            result.exit_code = completed.returncode
        except FileNotFoundError as exc:
            output.write(f"{exc}\n")
            result.exit_code = 127
        except subprocess.TimeoutExpired:
            output.write(f"Command exceeded {timeout} seconds\n")
            result.exit_code = 124
        output.write(f"\nExit code = {result.exit_code}\n")
    return result.exit_code == 0


def clean_environment() -> dict[str, str]:
    prefixes = ("CHAINFORENSIS_", "V2_", "CF_V2_LEDGER_", "SEPOLIA_")
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith(prefixes)}
    env.update(PYTHON_DOTENV_DISABLED="1", DOTENV_CONFIG_PATH=os.devnull,
               HARDHAT_DISABLE_TELEMETRY="true", RECOVERY_ENGINE="rule_based",
               CHAINFORENSIS_API_KEY="v0-local-regression-test")
    return env


def wait_for_node(process: subprocess.Popen, rpc: str) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(
        rpc, data=b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}',
        headers={"Content-Type": "application/json"},
    )
    for _ in range(40):
        if process.poll() is not None:
            raise RuntimeError(f"Hardhat node exited with code {process.returncode}")
        try:
            with opener.open(request, timeout=0.5) as response:
                if json.load(response).get("result") == "0x7a69":
                    return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.25)
    raise RuntimeError("The loopback Hardhat node did not become ready")


@contextmanager
def isolated_node(env: dict[str, str], stderr):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    rpc = f"http://127.0.0.1:{port}"
    command = (*HARDHAT, "node", "--hostname", "127.0.0.1", "--port", str(port))
    with subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                          stderr=stderr) as process:
        try:
            wait_for_node(process, rpc)
            yield rpc
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def python_v1(setup: Result, tests: Result, logs: Path, env: dict[str, str]) -> None:
    with TemporaryDirectory() as temporary, (logs / "local-node.stderr.log").open("w", encoding="utf-8") as node_errors:
        database = (Path(temporary) / "integration.db").as_posix()
        try:
            with isolated_node(env, node_errors) as rpc:
                deployment = subprocess.run(
                    ("node", "scripts_v2/local_ledger.cjs", rpc), cwd=ROOT, env=env,
                    check=True, capture_output=True, text=True, timeout=30,
                )
                ledger = json.loads(deployment.stdout)
                setup.exit_code = 0
                (logs / "local-ledger.log").write_text("Loopback deployment succeeded\nExit code = 0\n", encoding="utf-8")
                local_env = dict(env, CHAINFORENSIS_RPC_URL=rpc,
                                 CHAINFORENSIS_CONTRACT_ADDRESS=ledger["address"],
                                 CHAINFORENSIS_PRIVATE_KEY=ledger["privateKey"],
                                 CHAINFORENSIS_DATABASE_URL=f"sqlite:///{database}",
                                 COVERAGE_FILE=str(Path(temporary) / ".coverage"))
                run(tests, (*PYTHON, "pytest", "tests", "-ra", "--cov=chainforensics", "--cov-fail-under=80",
                            f"--cov-report=json:{logs / 'python-v1-coverage.json'}", "--cov-report=term"),
                    logs / "pytest-v1.log", local_env)
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            setup.exit_code = getattr(exc, "returncode", 1)
            (logs / "local-ledger.log").write_text(f"Loopback setup failed: {exc}\nExit code = {setup.exit_code}\n",
                                                  encoding="utf-8")


def print_summary(results: list[Result]) -> None:
    print("| Suite | Result | Exit code |")
    print("| --- | --- | ---: |")
    for result in results:
        code = result.exit_code
        status = "BLOCKED" if code is None else "PASS" if code == 0 else "FAIL"
        print(f"| {result.suite} | {status} | {code if code is not None else '—'} |")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, default=ROOT / "baseline/v0-gate")
    parser.add_argument("--baseline", choices=("original", "corrected"), default="original")
    parser.add_argument("--v2-contract-workspace", type=Path,
                        help="include live V2 integration using this compiled Hardhat workspace")
    args = parser.parse_args()
    logs = args.logs.resolve()
    logs.mkdir(parents=True, exist_ok=True)
    before, hardhat, setup, v1, golden, v2, after = results = [
        Result(name) for name in (
            "Frozen manifest (before)", "Hardhat v1", "Loopback ledger setup", "Pytest v1",
            "Golden API", "All v2 suites", "Frozen manifest (after)",
        )
    ]
    env = clean_environment()
    env["CF_TEST_BASELINE"] = args.baseline
    integrity = (*PYTHON, "tests_v2.integrity")
    if run(before, integrity, logs / "manifest-before.log", env):
        run(hardhat, (*HARDHAT, "test", "--no-compile"), logs / "hardhat-v1.log", env)
        python_v1(setup, v1, logs, env)
        run(golden, (*PYTHON, "pytest", "tests_v2/test_regression.py::test_v1_api_matches_golden", "-ra"),
            logs / "golden.log", env)
        with TemporaryDirectory() as temporary:
            v2_env = dict(env, COVERAGE_FILE=str(Path(temporary) / ".coverage"))
            suites = ("tests_v2", "tests_v1_revision") if args.baseline == "corrected" else ("tests_v2",)
            if args.v2_contract_workspace is not None:
                v2_env["CF_V2_CONTRACT_WORKSPACE"] = str(args.v2_contract_workspace.resolve())
                suites += ("integration_v2",)
            # The V7 process-loss tests wait for real heartbeat and recovery deadlines.
            timeout = INTEGRATION_TIMEOUT if args.v2_contract_workspace is not None else TIMEOUT
            run(v2, (*PYTHON, "pytest", *suites, "-ra", "--cov=cf_v2", "--cov-fail-under=85",
                     f"--cov-report=json:{logs / 'python-v2-coverage.json'}", "--cov-report=term"),
                logs / "pytest-v2.log", v2_env, timeout=timeout)
        run(after, integrity, logs / "manifest-after.log", env)
    print_summary(results)
    return int(any(result.exit_code != 0 for result in results))


if __name__ == "__main__":
    raise SystemExit(main())
