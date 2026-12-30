"""Bounded defensive flow replay and RPC telemetry processing."""

import asyncio
import logging
import random
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import monotonic_ns
from typing import Annotated, Literal

from pydantic import Field

from cf_v2.security_event import EventEntity, EventModel, RedactedDetails, Reference, SecurityEvent, Timestamp
from cf_v2.v1_event_adapter import CLASSIFICATION

LOG = logging.getLogger(__name__)
RPC_PORTS = frozenset({8545, 8546, 30303})


@dataclass
class QueueMetrics:
    accepted: int = 0
    dropped: int = 0
    errors: int = 0
    queue_ns: int = 0
    processing_ns: int = 0
    processed: int = 0
    active_since_ns: int | None = None


class Ingestion:
    def __init__(self, capacity, detect, submit):
        if not 1 <= capacity <= 100_000:
            raise ValueError("Invalid ingestion capacity")
        self.queue = asyncio.Queue(capacity)
        self.detect = detect
        self.submit = submit
        self.metrics = QueueMetrics()

    @property
    def depth(self):
        return self.queue.qsize()

    def offer(self, record):
        try:
            self.queue.put_nowait((monotonic_ns(), record))
        except asyncio.QueueFull:
            self.metrics.dropped += 1
            if self.metrics.dropped & (self.metrics.dropped - 1) == 0:
                LOG.warning("monitor_drop_newest count=%d", self.metrics.dropped)
            return False
        self.metrics.accepted += 1
        return True

    async def run(self):
        while True:
            queued, record = await self.queue.get()
            started = monotonic_ns()
            self.metrics.active_since_ns = queued
            self.metrics.queue_ns += started - queued
            try:
                for event in await asyncio.to_thread(self.detect, record):
                    self.submit(event)
            except Exception:
                self.metrics.errors += 1
                LOG.warning("monitor_processing_error")
            finally:
                self.metrics.processing_ns += monotonic_ns() - started
                self.metrics.processed += 1
                self.metrics.active_since_ns = None
                self.queue.task_done()


@dataclass(frozen=True)
class ReplaySource:
    kind: Literal["cicids2017", "synthetic", "lab_capture"]
    name: str


@dataclass(frozen=True)
class FlowRecord:
    observation_id: str
    timestamp: datetime
    source: ReplaySource
    features: dict
    entity: EventEntity | None = None
    destination_port: int | None = None


def cicids_records(path, source, *, limit, start):
    import pandas as pd
    from chainforensics.features import FEATURE_COLUMNS
    from chainforensics.ingestion import _normalize_columns

    if source.kind != "cicids2017" or not 1 <= limit <= 1_000_000:
        raise ValueError("CICIDS replay requires explicit provenance and a bounded row limit")
    if not Path(path).is_file():
        raise FileNotFoundError(path)
    index = 0
    with pd.read_csv(path, chunksize=256, nrows=limit) as chunks:
        for chunk in chunks:
            frame, _ = _normalize_columns(chunk)
            if not set(FEATURE_COLUMNS).issubset(frame.columns):
                raise ValueError("CSV lacks the required detector feature columns")
            for row in frame[FEATURE_COLUMNS].to_dict("records"):
                index += 1
                yield FlowRecord(f"{source.name}:{index}", start + timedelta(milliseconds=index), source, row)


async def replay(records, ingestion, *, seed, mean_gap=0.01, sleep=asyncio.sleep):
    if not 0 <= mean_gap <= 60:
        raise ValueError("Invalid replay timing")
    rng = random.Random(seed)
    for row in records:
        await sleep(rng.uniform(mean_gap / 2, mean_gap * 1.5))
        ingestion.offer(row)
    await ingestion.queue.join()


def flow_detector(artifact):
    import pandas as pd
    from chainforensics.features import FEATURE_COLUMNS
    from chainforensics.model import predict

    def detect(row):
        if set(row.features) != set(FEATURE_COLUMNS):
            raise ValueError("Incomplete detector feature vector")
        prediction, = predict(artifact, pd.DataFrame([row.features], columns=FEATURE_COLUMNS))
        label = prediction.label
        if label.casefold() == "benign":
            return ()
        severity, stage = CLASSIFICATION.get(label.casefold(), ("unknown", "none"))
        source = row.entity or EventEntity(kind="client_id", value=f"dataset:{row.source.name}")
        return (SecurityEvent(
            id=row.observation_id, ts=row.timestamp, layer="flow", entity=source, type=label,
            severity=severity, confidence=prediction.probabilities[label], stage=stage,
            details=RedactedDetails(destination_port=row.destination_port), incident_ref=None,
        ),)
    return detect


Count = Annotated[int, Field(ge=2, le=10_000)]


class RPCConfig(EventModel):
    raw_transaction_threshold: Count = 20
    authentication_threshold: Count = 5
    probe_threshold: Annotated[int, Field(ge=2, le=3)] = 3
    window_seconds: Annotated[int, Field(ge=1, le=3600)] = 30
    max_sources: Annotated[int, Field(ge=1, le=100_000)] = 4096
    privileged_sources: tuple[EventEntity, ...] = ()


class RPCTelemetry(EventModel):
    id: Reference
    ts: Timestamp
    source: EventEntity
    kind: Literal["rpc_request", "auth_failure", "connection_attempt"]
    method: Annotated[str, Field(pattern=r"^[a-zA-Z][a-zA-Z0-9_]{0,79}$")] | None = None
    destination_port: Annotated[int, Field(ge=1, le=65535)] | None = None
    incident_ref: Reference | None = None


class RPCMonitor:
    def __init__(self, config):
        self.config = config
        self.sources = OrderedDict()
        self.evictions = 0
        self.last_timestamp = None

    def detect(self, row):
        if self.last_timestamp is not None and row.ts < self.last_timestamp:
            raise ValueError("RPC observations must be time ordered")
        self.last_timestamp = row.ts
        if row.kind == "rpc_request" and row.method:
            namespace = row.method.partition("_")[0]
            if namespace in {"admin", "personal", "debug"} and row.source not in self.config.privileged_sources:
                return self.event(row, "rpc_privileged_namespace", "high", 1.0, "access")
            if row.method == "eth_sendRawTransaction":
                return self.threshold(row, "rpc_transaction_burst", self.config.raw_transaction_threshold,
                                      severity="medium", confidence=0.65, stage="execution")
        if row.kind == "auth_failure":
            return self.threshold(row, "rpc_repeated_auth_failure", self.config.authentication_threshold,
                                  severity="high", confidence=0.8, stage="access")
        if row.kind == "connection_attempt" and row.destination_port in RPC_PORTS:
            return self.threshold(row, "rpc_port_probe", self.config.probe_threshold,
                                  severity="medium", confidence=0.6, stage="recon", distinct=True)
        return ()

    def threshold(self, row, reason, threshold, *, severity, confidence, stage, distinct=False):
        key = (row.source.kind, row.source.value, reason)
        if key not in self.sources and len(self.sources) >= self.config.max_sources:
            self.sources.popitem(last=False)
            self.evictions += 1
        observations = self.sources.setdefault(key, deque(maxlen=threshold))
        self.sources.move_to_end(key)
        cutoff = row.ts - timedelta(seconds=self.config.window_seconds)
        while observations and observations[0][0] <= cutoff:
            observations.popleft()
        was_above = len(observations) >= threshold
        if distinct:
            for previous in tuple(observations):
                if previous[1] == row.destination_port:
                    observations.remove(previous)
        observations.append((row.ts, row.destination_port))
        if len(observations) == threshold and not was_above:
            return self.event(row, reason, severity, confidence, stage)
        return ()

    @staticmethod
    def event(row, reason, severity, confidence, stage):
        return (SecurityEvent(id=row.id, ts=row.ts, layer="rpc", entity=row.source, type=reason,
                              severity=severity, confidence=confidence, stage=stage,
                              details=RedactedDetails(destination_port=row.destination_port),
                              incident_ref=row.incident_ref),)


def capture_lab(interface, network, duration, observations):
    """Collect authorized IPv4 TCP SYN metadata without retaining packets."""
    from ipaddress import IPv4Network
    from uuid import uuid4

    from scapy.all import IP, TCP, sniff

    scope = IPv4Network(network)
    if not interface or not 0 < duration <= 3600 or not 1 <= observations <= 100_000:
        raise ValueError("Invalid capture configuration")
    captured = []

    def observe(packet):
        ip, tcp = packet[IP], packet[TCP]
        captured.append(RPCTelemetry(
            id=uuid4().hex, ts=datetime.now(timezone.utc),
            source=EventEntity(kind="ip", value=ip.src), kind="connection_attempt",
            destination_port=tcp.dport,
        ))

    sniff(iface=interface, timeout=duration, count=observations, store=False, prn=observe,
          filter=f"ip and tcp and src net {scope} and dst net {scope} and "
                 "tcp[13] & 18 = 2 and (dst port 8545 or dst port 8546 or dst port 30303)")
    return captured
