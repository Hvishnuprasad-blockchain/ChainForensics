"""Measure fake notification acknowledgments or one owner-authorized Telegram acknowledgment."""

import argparse
import asyncio
import http.client
import json
import os
import platform
import re
import statistics
import tempfile
from datetime import datetime, timezone
from math import ceil
from pathlib import Path
from time import perf_counter, time

from cf_v2.alerts import AlertConfig, AlertStore, DeliveryWorkers
from cf_v2.security_event import EventEntity, RedactedDetails, SecurityEvent


async def fake():
    samples, delay = 40, 0.01
    config = AlertConfig(capacity=64, rate=3 * samples)
    with tempfile.TemporaryDirectory(prefix="cf-v5-latency-") as directory:
        store = AlertStore(Path(directory) / "alerts.sqlite3", config, ["telegram", "smtp", "desktop"])

        async def provider(_message):
            await asyncio.sleep(delay)

        bindings = {channel: provider for channel in ("telegram", "smtp", "desktop")}
        workers = DeliveryWorkers(store, bindings)
        for index in range(samples):
            detected = time()
            event = SecurityEvent(id=f"fake-{index}", ts=datetime.now(timezone.utc), layer="rpc",
                                  entity=EventEntity(kind="client_id", value=f"fixture-{index}"),
                                  type="rpc_transaction_burst", severity="critical", confidence=0.65,
                                  stage="execution", details=RedactedDetails(), incident_ref=None)
            await asyncio.to_thread(store.aggregate, event, detected=detected)
        async def drain(channel):
            while await workers.step(channel):
                pass
        await asyncio.gather(*(drain(channel) for channel in bindings))
        results = {}
        with store.transaction(write=False) as db:
            for channel in bindings:
                rows = db.execute("SELECT * FROM v5_delivery WHERE channel=?", (channel,)).fetchall()
                elapsed = sorted(1000 * (row["t_send_ack"] - row["t_detect"])
                                 for row in rows if row["t_send_ack"] is not None)
                results[channel] = {
                    "success": len(elapsed), "failure": samples - len(elapsed),
                    "mean_ms": statistics.mean(elapsed) if elapsed else None,
                    "median_ms": statistics.median(elapsed) if elapsed else None,
                    "p95_ms": elapsed[ceil(len(elapsed) * 0.95) - 1] if elapsed else None,
                    "maximum_ms": max(elapsed) if elapsed else None,
                    "mean_enqueue_ms": statistics.mean(1000 * (r["t_enqueued"] - r["t_detect"]) for r in rows),
                    "mean_queue_ms": statistics.mean(1000 * (r["t_started"] - r["t_enqueued"]) for r in rows),
                }
        return {"mode": "fake_provider", "python": platform.python_version(), "environment": platform.platform(),
                "workload": "burst of distinct critical groups", "sample_count_per_channel": samples,
                "queue_capacity_per_channel": config.capacity, "configured_delay_ms": delay * 1000,
                "channels": results}


def real():
    token = os.getenv("V2_TELEGRAM_BOT_TOKEN", "")
    allowed = os.getenv("V2_TELEGRAM_ALLOWED_CHAT_IDS", "").split(",")
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token) or any(
        not re.fullmatch(r"-?[1-9][0-9]{0,15}", chat) for chat in allowed
    ):
        raise SystemExit("Configure the verified Telegram token and authorized chat IDs first.")
    chat = input("Authorized destination chat ID for one measurement: ").strip()
    if chat not in allowed:
        raise SystemExit("Chat is outside the configured allowlist.")
    client = http.client.HTTPSConnection("api.telegram.org", timeout=15)
    started = perf_counter()
    try:
        client.request("POST", f"/bot{token}/sendMessage",
                       body=json.dumps({"chat_id": chat, "text": "ChainForensics V5 owner latency test"}),
                       headers={"Content-Type": "application/json"})
        response = client.getresponse()
        if response.status != 200:
            raise SystemExit(f"Telegram rejected the measurement with HTTP {response.status}.")
        if json.load(response).get("ok") is not True:
            raise SystemExit("Telegram did not acknowledge the measurement.")
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise SystemExit(f"Telegram measurement failed ({type(exc).__name__}).") from None
    finally:
        client.close()
    return {"mode": "owner_telegram_api", "sample_count": 1, "success": 1,
            "api_ack_ms": round((perf_counter() - started) * 1000, 3),
            "python": platform.python_version()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner-telegram", action="store_true")
    args = parser.parse_args()
    print(json.dumps(real() if args.owner_telegram else asyncio.run(fake()), indent=2))
