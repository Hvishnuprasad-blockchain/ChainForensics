"""Bounded gateway evidence handoff to the approved logger."""

import asyncio
import logging
from datetime import datetime, timezone
from pathlib import Path

from cf_v2.hash_provider import HashProvider
from cf_v2.ledger_client import Web3AnchorTransport, reader_from_environment
from cf_v2.logging_strategy import EvidenceLogger
from cf_v2.security_event import EventEntity, RedactedDetails, SecurityEvent

LOG = logging.getLogger(__name__)


class Evidence:
    def __init__(self, logger, capacity=256):
        self.logger = logger
        self.pending = asyncio.Queue(capacity)
        self.healthy = True
        self.lost = 0
        self.accepted = 0
        self.anchor_status = None
        self.anchor_failed = False
        self.active = False

    def report(self, request_id, mode, route, method, transport, reason):
        event = SecurityEvent(
            id=request_id, ts=datetime.now(timezone.utc), layer="gateway",
            entity=EventEntity(kind="client_id", value="redacted"), type=reason,
            severity="medium" if reason.startswith(("gw_auth", "gw_injection", "gw_traversal")) else "low",
            confidence=0.6 if reason in {"gw_injection_indicator", "gw_traversal_indicator", "gw_field_length"} else 1.0,
            stage="access", details=RedactedDetails(gateway_mode=mode, route_template=route,
                                                     request_method=method, transport=transport),
            incident_ref=None,
        )
        try:
            self.pending.put_nowait(event)
        except asyncio.QueueFull:
            self.lost += 1
            self.mark_unhealthy()

    def mark_unhealthy(self):
        if self.healthy:
            LOG.error("gw_evidence_unavailable")
        self.healthy = False

    async def persist(self):
        while True:
            event = await self.pending.get()
            self.active = True
            try:
                backlog = getattr(self.logger, "unconfirmed_count", None)
                if backlog is not None and await asyncio.to_thread(backlog, 4096) >= 4096:
                    self.lost += 1
                    self.mark_unhealthy()
                    continue
                await asyncio.to_thread(self.logger.accept, event.id, event.model_dump(mode="json"))
                self.accepted += 1
            except Exception:
                self.lost += 1
                self.mark_unhealthy()
            finally:
                self.active = False
                self.pending.task_done()

    async def anchor(self):
        while True:
            try:
                status = getattr(self.logger, "anchor_status", None)
                if status:
                    self.anchor_status = await asyncio.to_thread(status)
                await asyncio.to_thread(self.logger.run_ready)
                self.anchor_failed = False
            except Exception:
                self.anchor_failed = True
                self.mark_unhealthy()
            await asyncio.sleep(0.25)


def configured_evidence(flags, env):
    reader, _ = reader_from_environment(HashProvider.from_flags(flags))
    path = env.get("CF_GATEWAY_EVIDENCE_DB")
    signer = env.get("CF_GATEWAY_LEDGER_SIGNER")
    if reader is None or not path or not Path(path).is_file() or not signer:
        raise ValueError("Gateway requires a migrated evidence database and ledger writer configuration")
    batch = env.get("CF_GATEWAY_LOG_BATCH_SIZE")
    interval = env.get("CF_GATEWAY_LOG_INTERVAL_NS")
    logger = EvidenceLogger.from_flags(path, Web3AnchorTransport(reader, signer), flags=flags,
                                       batch_size=int(batch) if batch else None,
                                       interval_ns=int(interval) if interval else None)
    if logger is None:
        raise ValueError("Gateway requires an approved V2 logging strategy")
    return Evidence(logger)
