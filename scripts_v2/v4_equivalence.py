"""Capture monitor-mode V1 equivalence and matched loopback latency."""

import argparse
import json
import logging
import os
import platform
import sys
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory
from time import perf_counter_ns, time
from unittest.mock import patch

def qualify(output):
    output = output.resolve()
    with TemporaryDirectory() as directory:
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("V2_", "CHAINFORENSIS_", "SEPOLIA_", "GROQ_", "CF_V2_LEDGER_"))}
        env.update(PYTHON_DOTENV_DISABLED="1",
                   CHAINFORENSIS_DATABASE_URL=f"sqlite:///{directory}/golden.db", RECOVERY_ENGINE="rule_based")
        with patch.dict(os.environ, env, clear=True):
            if "chainforensics.database.database" in sys.modules:
                raise RuntimeError("Golden runner requires a fresh Python process")
            from tests_v2.golden import API_KEY, _exercise_api, compare_snapshot

            os.environ["CHAINFORENSIS_API_KEY"] = API_KEY
            from chainforensics.database.database import engine

            if engine.url.get_backend_name() != "sqlite" or Path(engine.url.database).resolve() != Path(directory).resolve() / "golden.db":
                raise RuntimeError("Golden workload requires its isolated temporary database")
            from cf_v2.gateway.auth import Credentials, SigningKey
            from chainforensics.api.main import app
            from starlette.testclient import TestClient
            from tests_v2.test_gateway import ORIGIN, gateway, listening

            logging.getLogger("httpx").setLevel(logging.WARNING)

            now = int(time())
            creds = Credentials("fixture", "fixture", SigningKey("active", bytes(range(64)), now - 1, now + 360))
            try:
                with listening(app) as upstream:
                    proxy, _ = gateway(creds, upstream)

                    def factory(application, **options):
                        return TestClient(application, base_url=ORIGIN, **options)

                    observed = _exercise_api(factory, proxy.app)
                    compare_snapshot(observed)
                    dashboard_proxy, _ = gateway(creds, upstream)
                    with factory(dashboard_proxy.app) as browser:
                        dashboard = check_dashboard(browser, creds)
                    bench_proxy, _ = gateway(creds, upstream)
                    with listening(bench_proxy.app) as proxied:
                        stats = benchmark(upstream, proxied)
            finally:
                engine.dispose()
    output.write_text(json.dumps({"golden_cases": len(observed), "golden_match": True,
                                 "dashboard": dashboard, "latency": stats}, indent=2) + "\n",
                      encoding="utf-8")


def check_dashboard(browser, creds):
    from chainforensics.api import dashboard

    origin = str(browser.base_url).rstrip("/")
    token = creds.issue("browser-fixture", ("read", "operate"))
    sign_in = browser.post("/_gateway/session", headers={"Origin": origin, "Authorization": f"Bearer {token}"})
    sign_in.raise_for_status()
    form = {"attack_type": "DoS", "packet_count": 420, "src_ip": "198.51.100.99", "dst_ip": "192.0.2.25",
            "dst_port": 8443}
    with patch.object(dashboard, "Web3") as rpc:
        rpc.return_value.is_connected.return_value = False
        trigger = browser.post("/api/dashboard/trigger", headers={"Origin": origin}, json=form)
        trigger.raise_for_status()
        stats = browser.get("/api/dashboard/stats", headers={"Sec-Fetch-Site": "same-origin"})
        stats.raise_for_status()
    replay = next(row for row in stats.json()["incidents"]["items"] if row["id"] == trigger.json()["incident_id"])
    assert (replay["source_ip"], replay["destination_ip"], replay["destination_port"]) == (
        form["src_ip"], form["dst_ip"], form["dst_port"],
    )
    return {"session": sign_in.status_code, "trigger": trigger.status_code, "poll": stats.status_code,
            "incident_fields_preserved": True}


def benchmark(upstream, proxied):
    import httpx

    samples, warmup = 80, 20
    values = {"direct": [], "proxied": [], "added": []}
    with httpx.Client(base_url=upstream, trust_env=False) as direct, httpx.Client(
        base_url=proxied, trust_env=False, headers={"Host": "gateway.test"}
    ) as proxy:
        clients = {"direct": direct, "proxied": proxy}
        for index in range(warmup + samples):
            pair = {}
            for name in ("direct", "proxied") if index % 2 == 0 else ("proxied", "direct"):
                start = perf_counter_ns()
                response = clients[name].get("/health")
                pair[name] = (perf_counter_ns() - start) / 1_000_000
                response.raise_for_status()
            if index >= warmup:
                values["direct"].append(pair["direct"])
                values["proxied"].append(pair["proxied"])
                values["added"].append(pair["proxied"] - pair["direct"])
    return {"environment": platform.platform(), "python": platform.python_version(),
            "workload": "persistent loopback HTTP/1.1 GET /health, alternating order, one request at a time",
            "samples_per_lane": samples, "warmup_per_lane": warmup,
            "milliseconds": {name: {"mean": mean(lane), "p95": sorted(lane)[75]} for name, lane in values.items()}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    qualify(parser.parse_args().output)
