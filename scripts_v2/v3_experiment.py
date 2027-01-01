"""Seeded logging workloads, ledger measurements and disposable replica checks."""

import json
import os
import platform
import random
import socket
import sqlite3
import ssl
import subprocess
from collections import Counter
from collections.abc import Callable
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, field
from importlib.metadata import version
from pathlib import Path
from statistics import mean, quantiles
from tempfile import TemporaryDirectory
from time import perf_counter_ns, sleep

from web3 import Web3

from cf_v2.anchor_queue import AnchorOperation, AnchorTransport, SignedAnchor
from cf_v2.canonical import canonical_bytes
from cf_v2.flags import HashAlgorithm, LoggingMode
from cf_v2.hash_chain import GENESIS, ChainHead
from cf_v2.hash_provider import ALGORITHM_IDS, HashProvider
from cf_v2.ledger_client import BatchAnchor, EventAnchor, LedgerReader, LedgerSnapshot, Web3AnchorTransport
from cf_v2.logging_strategy import EvidenceLogger, strategy_for
from cf_v2.migration import migrate_up
from cf_v2.reconcile import reconcile
from scripts_v2.run_all import wait_for_node

SCHEMA_VERSION = 1
MILLISECOND = 1_000_000
SECOND = 1_000_000_000
BASELINE_LABEL = "Simulation of an asynchronous batching pattern; not a vendor measurement."
V2_GAS_RECEIPT = Path("baseline/v2-slice3.PzRt61/gas.json")
SIMULATED_CONFIRMATION_NS = 4 * MILLISECOND


@dataclass(frozen=True, slots=True)
class Configuration:
    seed: int
    workload: str
    events: int
    payload_bytes: int
    injected_faults: int
    strategy: str
    execution: str
    gas_price_gwei: float
    batch_size: int | None = None
    interval_ms: int | None = None
    algorithm: str = "sha512"
    dual_hash: bool = False


@dataclass(frozen=True, slots=True)
class Arrival:
    at_ns: int
    event_id: str
    payload: str


@dataclass(frozen=True, slots=True)
class Fault:
    at_ns: int
    position: int
    kind: str


def workload(config: Configuration) -> tuple[list[Arrival], list[Fault]]:
    if config.workload not in {"steady", "bursty"}:
        raise ValueError("Unknown research workload")
    if config.events < 1 or config.payload_bytes < 1 or config.injected_faults < 0:
        raise ValueError("Expected positive event and payload counts and a nonnegative fault count")
    data = random.Random(config.seed)
    timing = random.Random(f"{config.seed}:{config.workload}:arrivals")
    faults = random.Random(f"{config.seed}:{config.workload}:faults")
    arrivals = []
    now = 0
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    for index in range(config.events):
        if index:
            if config.workload == "steady":
                gap = timing.randint(16, 24)
            else:
                gap = timing.randint(80, 105) if index % 8 == 0 else timing.randint(1, 4)
            now += gap * MILLISECOND
        payload = "".join(data.choices(alphabet, k=config.payload_bytes))
        arrivals.append(Arrival(now, f"{config.seed}-{index + 1}", payload))
    schedule = [Fault(faults.randrange(now + 250 * MILLISECOND), faults.randrange(1, config.events + 1),
                      "modify" if index % 2 == 0 else "delete") for index in range(config.injected_faults)]
    return arrivals, sorted(schedule, key=lambda fault: fault.at_ns)


def percentile95(values: list[float]) -> float | None:
    if len(values) < 2:
        return values[0] if values else None
    return quantiles(values, n=100, method="inclusive")[94]


class ExperimentClock:
    def __init__(self, simulated: bool):
        self.simulated = simulated
        self.current = 0
        self.origin = perf_counter_ns()

    def __call__(self) -> int:
        return self.current if self.simulated else perf_counter_ns() - self.origin

    def wait_until(self, deadline: int) -> None:
        remaining = deadline - self()
        if remaining > 0:
            if self.simulated:
                self.current = deadline
            else:
                sleep(remaining / SECOND)


def make_snapshot(events: tuple[EventAnchor, ...], batches: tuple[BatchAnchor, ...]) -> LedgerSnapshot:
    head = ChainHead(events[-1].position, events[-1].digest) if events else GENESIS
    root = (batches[-1].root, batches[-1].number, batches[-1].last_event) if batches else (None, 0, 0)
    return LedgerSnapshot(head, root, events, batches)


class SimulatedTransport:
    """Project completed V2 operations into a logical ledger view for the reconciler."""

    identity = "isolated-research-simulation"

    def __init__(self, clock: ExperimentClock):
        self.clock = clock
        self.operations = {}
        self.confirmed = set()
        self.events = []
        self.batches = []

    def pending_nonce(self) -> int:
        return len(self.confirmed)

    def prepare(self, operation: AnchorOperation, nonce: int) -> SignedAnchor:
        key = nonce.to_bytes(32, "big")
        self.operations[key] = operation
        return SignedAnchor(key, key)

    def publish(self, transaction: SignedAnchor) -> None:
        key = transaction.transaction_hash
        if key in self.confirmed:
            return
        operation = self.operations[key]
        self.clock.wait_until(self.clock() + SIMULATED_CONFIRMATION_NS)
        if operation.kind == "event":
            self.events.append(EventAnchor(len(self.events) + 1, operation.digest, operation.previous))
        else:
            first = self.batches[-1].last_event + 1 if self.batches else 1
            count = operation.leaf_count
            self.batches.append(BatchAnchor(len(self.batches) + 1, first, first + count - 1, count,
                                           operation.digest, operation.previous))
        self.confirmed.add(key)

    def outcome(self, transaction: SignedAnchor, operation: AnchorOperation) -> bool | None:
        return True if transaction.transaction_hash in self.confirmed else None

    def snapshot(self) -> LedgerSnapshot:
        return make_snapshot(tuple(self.events), tuple(self.batches))


@dataclass(slots=True)
class Transaction:
    kind: str
    transaction_hash: str
    prepared_ns: int
    digest_words: int
    submission_ns: list[int] = field(default_factory=list)
    confirmed_ns: int | None = None
    gas_used: int | None = None
    status: str = "prepared"
    calldata_bytes: int | None = None


class ObservedTransport:
    def __init__(self, transport: AnchorTransport, clock: ExperimentClock,
                 receipt: Callable[[bytes, AnchorOperation], tuple[int, int | None]]):
        self.identity = transport.identity
        self.transport = transport
        self.clock = clock
        self.receipt = receipt
        self.transactions: dict[bytes, Transaction] = {}
        self.preparation_failures = 0
        self.submission_errors = 0

    def pending_nonce(self) -> int:
        return self.transport.pending_nonce()

    def prepare(self, operation: AnchorOperation, nonce: int) -> SignedAnchor:
        try:
            signed = self.transport.prepare(operation, nonce)
        except Exception:
            self.preparation_failures += 1
            raise
        key = signed.transaction_hash
        self.transactions[key] = Transaction(operation.kind, key.hex(), self.clock(), len(operation.digest.to_bytes()) // 32)
        return signed

    def publish(self, transaction: SignedAnchor) -> None:
        observation = self.transactions[transaction.transaction_hash]
        observation.submission_ns.append(self.clock())
        try:
            self.transport.publish(transaction)
        except Exception:
            self.submission_errors += 1
            raise

    def outcome(self, transaction: SignedAnchor, operation: AnchorOperation) -> bool | None:
        outcome = self.transport.outcome(transaction, operation)
        observation = self.transactions[transaction.transaction_hash]
        if outcome is not None and observation.status == "prepared":
            observation.status = "confirmed" if outcome else "failed"
            observation.confirmed_ns = self.clock() if outcome else None
            observation.gas_used, observation.calldata_bytes = self.receipt(transaction.transaction_hash, operation)
        return outcome


@contextmanager
def loopback(workspace: Path):
    workspace = workspace.resolve()
    node_version = subprocess.check_output(["node", "--version"], text=True).strip()
    if node_version != "v22.22.1":
        raise ValueError(f"Expected qualified Node v22.22.1, found {node_version}")
    artifact = workspace / "artifacts_v2/contracts_v2/ForensicLedgerV2.sol/ForensicLedgerV2.json"
    if not artifact.is_file():
        raise ValueError("The qualified compiled V2 ledger artifact is missing")
    hardhat = workspace / "node_modules/hardhat"
    if json.loads((hardhat / "package.json").read_text(encoding="utf-8"))["version"] != "3.18.0":
        raise ValueError("Expected qualified Hardhat 3.18.0")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = str(probe.getsockname()[1])
    rpc = f"http://127.0.0.1:{port}"
    with subprocess.Popen(
        ["node", str(hardhat / "dist/src/cli.js"), "--config", "hardhat.v2.config.js", "node",
         "--hostname", "127.0.0.1", "--port", port], cwd=workspace,
        env=os.environ | {"HARDHAT_DISABLE_TELEMETRY": "true"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            wait_for_node(process, rpc)
            yield Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 5})), artifact
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def deploy(web3: Web3, artifact: Path, algorithm: HashAlgorithm) -> tuple[LedgerReader, Web3AnchorTransport]:
    admin, guardian = web3.eth.accounts[:2]
    signer = web3.eth.account.create()
    definition = json.loads(artifact.read_text(encoding="utf-8"))
    deployer = web3.eth.contract(abi=definition["abi"], bytecode=definition["bytecode"])
    identifier = ALGORITHM_IDS[algorithm]
    txs = [web3.eth.send_transaction({"from": admin, "to": signer.address, "value": web3.to_wei(10, "ether")}),
           deployer.constructor(admin, guardian, identifier, identifier).transact({"from": admin})]
    funded, deployed = (web3.eth.wait_for_transaction_receipt(tx) for tx in txs)
    if funded.status != 1 or deployed.status != 1:
        raise RuntimeError("Local ledger setup failed")
    reader = LedgerReader(web3, deployed.contractAddress, artifact, chain_id=31337,
                          deployment_block=deployed.blockNumber, event_algorithm=algorithm, batch_algorithm=algorithm)
    tx = reader.contract.functions.setWriter(signer.address, True).transact({"from": admin})
    if web3.eth.wait_for_transaction_receipt(tx).status != 1:
        raise RuntimeError("Local writer grant failed")
    return reader, Web3AnchorTransport(reader, signer.key)


def measured_receipt(web3: Web3, key: bytes, operation: AnchorOperation) -> tuple[int, int]:
    return web3.eth.get_transaction_receipt(key).gasUsed, len(web3.eth.get_transaction(key).input)


def estimated_receipt(key: bytes, operation: AnchorOperation) -> tuple[int, None]:
    reference = json.loads(V2_GAS_RECEIPT.read_text(encoding="utf-8"))
    method = "anchorEvent" if operation.kind == "event" else "anchorBatchRoot"
    return reference[f"{method}.{8 * len(operation.digest.to_bytes())}bit"], None


@dataclass(frozen=True, slots=True)
class FixedView:
    ledger: LedgerSnapshot

    def snapshot(self) -> LedgerSnapshot:
        return self.ledger


def replica_findings(source: Path, replica: Path, provider: HashProvider, visible: int, fault: Fault,
                     snapshot: LedgerSnapshot) -> tuple[str, ...]:
    with closing(sqlite3.connect(source)) as clean, closing(sqlite3.connect(replica)) as db, db:
        clean.backup(db)
        db.execute("DELETE FROM v2_chain_events WHERE position>?", (visible,))
        tip = db.execute("SELECT digest FROM v2_chain_events WHERE position=?", (visible,)).fetchone()
        db.execute("UPDATE v2_chain_head SET position=?, digest=? WHERE singleton=1",
                   (visible, None if tip is None else tip[0]))
        if fault.kind == "modify":
            cursor = db.execute("UPDATE v2_chain_events SET evidence=? WHERE position=?",
                                (canonical_bytes({"synthetic_integrity_fault": True}), fault.position))
        else:
            cursor = db.execute("DELETE FROM v2_chain_events WHERE position=?", (fault.position,))
        if cursor.rowcount != 1:
            raise RuntimeError("Eligible fault must affect exactly one disposable record")
    return tuple(finding.code for finding in reconcile(replica, provider, FixedView(snapshot))
                 if finding.status == "violation")


def evaluate_faults(source: Path, replica: Path, provider: HashProvider, schedule: list[Fault],
                    timings: list[dict], snapshot: LedgerSnapshot, deadline: int) -> list[dict]:
    results = []
    for fault in schedule:
        target = timings[fault.position - 1]
        if fault.at_ns < target["wal_ack_ns"]:
            results.append(asdict(fault) | {"phase": "ineligible", "reason": "evidence_not_yet_visible"})
            continue
        visible = sum(event["wal_ack_ns"] <= fault.at_ns for event in timings)
        confirmed = sum(event["event_confirm_ns"] <= fault.at_ns for event in timings)
        batches = tuple(batch for batch in snapshot.batches
                        if timings[batch.last_event - 1]["commit_ns"] <= fault.at_ns)
        provisional = make_snapshot(snapshot.events[:confirmed], batches)
        first = replica_findings(source, replica, provider, visible, fault, provisional)
        final = replica_findings(source, replica, provider, len(timings), fault, snapshot)
        results.append(asdict(fault) | {
            "phase": "post_commit" if fault.at_ns >= target["commit_ns"] else "pre_commit",
            "event_anchor_confirmed_at_injection": fault.at_ns >= target["event_confirm_ns"],
            "detected_at_injection": bool(first), "detected_by_deadline": bool(final or first),
            "observation_deadline_ns": deadline, "first_findings": first, "deadline_findings": final,
        })
    return results


def summarize(timings: list[dict], transactions: list[Transaction], faults: list[dict], gas_price_gwei: float) -> dict:
    windows = [(event["commit_ns"] - event["occurrence_ns"]) / MILLISECOND for event in timings]
    latency = [(event["commit_ns"] - event["accepted_ns"]) / MILLISECOND for event in timings]
    total_gas = sum(tx.gas_used or 0 for tx in transactions)
    count = len(timings)
    elapsed = (max(event["commit_ns"] for event in timings) - timings[0]["occurrence_ns"]) / SECOND if count else 0
    result = {
        "committed_events": count, "tamper_mean_ms": mean(windows) if count else None,
        "tamper_p95_ms": percentile95(windows), "tamper_max_ms": max(windows, default=None),
        "commit_latency_ms": mean(latency) if count else None,
        "throughput_events_s": count / elapsed if elapsed > 0 else None,
        "gas_per_event": total_gas / count if count else None,
        "transaction_count": sum(tx.gas_used is not None for tx in transactions),
        "confirmed_transactions": sum(tx.status == "confirmed" for tx in transactions),
        "failed_transactions": sum(tx.status == "failed" for tx in transactions),
        "submission_attempts": sum(len(tx.submission_ns) for tx in transactions),
        "retries": sum(max(len(tx.submission_ns) - 1, 0) for tx in transactions),
        "total_gas": total_gas,
        "estimated_cost_eth": total_gas * gas_price_gwei / 1_000_000_000,
        "eligible_pre_commit": sum(fault["phase"] == "pre_commit" for fault in faults),
        "eligible_post_commit": sum(fault["phase"] == "post_commit" for fault in faults),
        "ineligible_faults": sum(fault["phase"] == "ineligible" for fault in faults),
    }
    for metric, start, end in (
        ("ingestion_delay_ms", "occurrence_ns", "accepted_ns"),
        ("wal_ack_latency_ms", "accepted_ns", "wal_ack_ns"),
        ("batching_delay_ms", "accepted_ns", "flush_ns"),
        ("queue_to_submission_ms", "queue_entry_ns", "submission_ns"),
        ("submission_to_confirmation_ms", "commit_submission_ns", "commit_ns"),
    ):
        result[metric] = mean((event[end] - event[start]) / MILLISECOND for event in timings) if count else None
    for kind, label in (("modify", "modification"), ("delete", "deletion")):
        for phase in (None, "pre_commit", "post_commit"):
            eligible = [fault for fault in faults if fault["kind"] == kind and fault["phase"] != "ineligible"
                        and (phase is None or fault["phase"] == phase)]
            prefix = f"{phase}_" if phase else ""
            missed = sum(not fault["detected_by_deadline"] for fault in eligible)
            immediate_misses = sum(not fault["detected_at_injection"] for fault in eligible)
            result[f"{prefix}eligible_{label}"] = len(eligible)
            result[f"{prefix}undetected_{label}_rate"] = missed / len(eligible) if eligible else None
            result[f"{prefix}immediately_undetected_{label}_rate"] = immediate_misses / len(eligible) if eligible else None
    return result


def run(config: Configuration, local: tuple[Web3, Path] | None = None, *, observe_storage: bool = False) -> dict:
    if config.execution not in {"simulation", "measured"} or (config.execution == "measured") != (local is not None):
        raise ValueError("Measured experiments require the isolated local ledger")
    baseline = config.strategy == "async_baseline"
    if baseline and local is not None:
        raise ValueError("The asynchronous reference is a simulation")
    strategy = strategy_for(LoggingMode.TIME_BATCHED if baseline else LoggingMode(config.strategy),
                            batch_size=config.batch_size,
                            interval_ns=None if config.interval_ms is None else config.interval_ms * MILLISECOND)
    arrivals, fault_schedule = workload(config)
    provider = HashProvider(HashAlgorithm(config.algorithm), config.dual_hash)
    result = {"schema_version": SCHEMA_VERSION, "configuration": asdict(config),
              "arrival_schedule": [asdict(arrival) for arrival in arrivals],
              "integrity_fault_schedule": [asdict(fault) for fault in fault_schedule],
              "gas_source": "local_chain_receipts" if local else str(V2_GAS_RECEIPT),
              "confirmation_depth": 1, "baseline_label": BASELINE_LABEL if baseline else None}
    with TemporaryDirectory(prefix="cf-v3-experiment-") as directory:
        path = Path(directory) / "writer.db"
        migrate_up(path, provider)
        if local is not None:
            reader, transport = deploy(*local, provider.algorithm)
            clock = ExperimentClock(False)
            observed = ObservedTransport(transport, clock, lambda key, op: measured_receipt(local[0], key, op))
        else:
            clock = ExperimentClock(True)
            reader = transport = SimulatedTransport(clock)
            observed = ObservedTransport(transport, clock, estimated_receipt)
        logger = EvidenceLogger(path, provider, observed, strategy, clock_ns=clock)
        times = []
        deadline = None
        origin = clock()
        error = None
        try:
            for arrival in arrivals:
                occurrence = origin + arrival.at_ns
                if deadline is not None and deadline <= occurrence:
                    clock.wait_until(deadline)
                    logger.run_ready()
                    deadline = None
                clock.wait_until(occurrence)
                accepted = logger.accept(arrival.event_id, {"payload": arrival.payload})
                times.append({"position": accepted.record.position, "occurrence_ns": occurrence,
                              "accepted_ns": accepted.accepted_ns, "wal_ack_ns": accepted.acknowledged_ns,
                              "digest": accepted.record.digest.hex})
                if config.interval_ms is not None and (deadline is None or accepted.accepted_ns >= deadline):
                    deadline = accepted.accepted_ns + config.interval_ms * MILLISECOND
                logger.run_ready()
            logger.finish()
            snapshot = reader.snapshot()
            findings = reconcile(path, provider, FixedView(snapshot))
            if findings:
                raise RuntimeError(f"Clean experiment evidence did not reconcile: {Counter(f.code for f in findings)}")
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"

        transactions = list(observed.transactions.values())
        with closing(sqlite3.connect(path)) as db:
            tx_by_id = {item: observed.transactions.get(key) for item, key in
                        db.execute("SELECT id, transaction_hash FROM v2_anchor_queue")}
        complete = []
        for event, commitment in zip(times, logger.commitments(), strict=True):
            event_tx = tx_by_id.get(commitment.event_item)
            commit_tx = tx_by_id.get(commitment.commit_item)
            event.update({"flush_ns": commitment.flush_ns, "queue_entry_ns": commitment.flush_ns,
                          "batch": commitment.batch, "submission_ns": None, "event_confirm_ns": None,
                          "commit_submission_ns": None, "commit_ns": None})
            if event_tx and event_tx.submission_ns:
                event.update(submission_ns=event_tx.submission_ns[0], event_confirm_ns=event_tx.confirmed_ns)
            if commit_tx and commit_tx.confirmed_ns is not None:
                event.update(commit_submission_ns=commit_tx.submission_ns[0], commit_ns=commit_tx.confirmed_ns)
                complete.append(event)
        observation_deadline = max([origin + fault.at_ns for fault in fault_schedule] + [clock()])
        faults = []
        if error is None and len(complete) == config.events:
            absolute_faults = [Fault(origin + item.at_ns, item.position, item.kind) for item in fault_schedule]
            faults = evaluate_faults(path, Path(directory) / "verification-copy.db", provider,
                                     absolute_faults, times, snapshot, observation_deadline)
        else:
            error = error or "Some expected events did not reach confirmation"
        result.update(status="complete" if error is None else "incomplete", error=error,
                      origin_ns=origin, observation_deadline_ns=observation_deadline,
                      event_timings=times, transactions=[asdict(tx) for tx in transactions], fault_results=faults,
                      preparation_failures=observed.preparation_failures, submission_errors=observed.submission_errors,
                      metrics=summarize(complete, transactions, faults, config.gas_price_gwei))
        if observe_storage and local is not None:
            eth = local[0].eth
            address = reader.contract.address
            after = eth.block_number
            names = ("event_hi", "event_lo", "batch_hi", "batch_lo", "packed_counters_and_pause")
            result["fixed_storage_slots"] = [
                {"slot": index, "field": name,
                 "deployment": eth.get_storage_at(address, index, reader.deployment_block).hex(),
                 "after_stream": eth.get_storage_at(address, index, after).hex()}
                for index, name in enumerate(names)
            ]
    return result


def environment() -> dict:
    cpuinfo = Path("/proc/cpuinfo")
    details = {}
    if cpuinfo.is_file():
        first_cpu = cpuinfo.read_text(encoding="utf-8").split("\n\n", 1)[0]
        details = dict(line.split(":", 1) for line in first_cpu.splitlines() if ":" in line)
        details = {key.strip(): value.strip() for key, value in details.items()}
    features = details.get("flags", details.get("Features", "")).split()
    return {"platform": platform.platform(), "architecture": platform.machine(), "kernel": platform.release(),
            "cpu_model": details.get("model name", platform.processor()),
            "cpu_sha_features": [flag for flag in features if flag.startswith("sha")],
            "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION,
            "sqlite": sqlite3.sqlite_version, "web3": version("web3"), "pycryptodome": version("pycryptodome")}
