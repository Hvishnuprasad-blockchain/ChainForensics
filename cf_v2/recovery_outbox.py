"""Fenced, persist-before-publish recovery confirmation and canonical reconciliation."""

import asyncio
import json
import logging
import sqlite3
from dataclasses import asdict, dataclass

from cf_v2.canonical import canonical_bytes
from cf_v2.recovery_evidence import Observation, Remediation
from cf_v2.recovery_migration import bind_confirmation
from cf_v2.recovery_verifier import POLICY, SLOTS

LOG = logging.getLogger(__name__)
POLL = 2_000
LEASE = 30_000
HORIZON = 32
DEPTH = 3
BROADCAST_WINDOW = 600_000
REPLACEMENT_DELAY = 60_000
DELAYS = (2_000, 4_000, 8_000, 16_000, 32_000, 32_000)
LATCHED = {"deep_reorganization", "chain_conflict", "nonce_conflict"}


class ChainUnavailable(RuntimeError):
    """RPC failed or a submission acknowledgement could not be trusted."""


@dataclass(frozen=True, slots=True)
class Transaction:
    hash: str
    raw: bytes
    nonce: int
    fee: int


@dataclass(frozen=True, slots=True)
class Receipt:
    tx: str
    block: int
    block_hash: str
    log_index: int | None


@dataclass(frozen=True, slots=True)
class ChainView:
    state: str
    height: int
    latest_nonce: int
    pending_nonce: int
    authorized: bool
    fee: int
    receipt: Receipt | None = None
    pending_hash: str | None = None
    prior_canonical: bool | None = None


class ConfirmationOutbox:
    """Coordinates a dedicated registry signer in the verifier's database."""

    def __init__(self, verifier, transport, *, enabled=False):
        self.verifier, self.transport, self.enabled = verifier, transport, enabled
        self.binding = canonical_bytes(transport.binding).decode()
        with verifier._write() as db:
            bind_confirmation(db, self.binding)

    @staticmethod
    def _observe(db, attempt, stamp, reason, details=None):
        db.execute("INSERT INTO v8_confirmation_observation(attempt,stamp_ms,reason,details) VALUES (?,?,?,?)",
                   (attempt, stamp, reason, canonical_bytes(details).decode() if details is not None else None))

    def set_mode(self, mode):
        if mode not in ("normal", "drain", "hold"):
            raise ValueError("Unknown confirmation mode")
        with self.verifier._write() as db:
            now = self.verifier._now(db)
            if now is None:
                return False
            previous = db.execute("SELECT mode FROM v8_confirmation_config").fetchone()[0]
            if mode != previous:
                db.execute("UPDATE v8_confirmation_config SET mode=?", (mode,))
                self._observe(db, None, now, "mode_changed", {"from": previous, "to": mode})
            return True

    def _claim(self):
        with self.verifier._write() as db:
            now = self.verifier._now(db)
            if now is None:
                return None
            row = db.execute("""SELECT * FROM v8_confirmation_outbox WHERE due_ms<=? AND lease_ms<=?
                AND status<>'awaiting_witness' AND (status<>'blocked' OR sends>0 OR reason IN
                    ('security_hold','disabled','registry_authorization_unavailable','authorization_unavailable'))
                ORDER BY due_ms,attempt LIMIT 1""", (now, now)).fetchone()
            if row is None:
                return None
            fence = row["fence"] + 1
            db.execute("UPDATE v8_confirmation_outbox SET fence=?,lease_ms=?,due_ms=? WHERE attempt=?",
                       (fence, now + LEASE, now + POLL, row["attempt"]))
            txs = tuple(Transaction(tx["hash"], tx["raw"], tx["nonce"], tx["fee"]) for tx in db.execute(
                "SELECT * FROM v8_confirmation_transaction WHERE attempt=? ORDER BY revision", (row["attempt"],)))
            prior = Receipt(**json.loads(row["receipt"])) if row["receipt"] else None
            return row["attempt"], row["evidence"], fence, txs, prior

    def _owned(self, db, attempt, fence, now):
        return db.execute("SELECT * FROM v8_confirmation_outbox WHERE attempt=? AND fence=? AND lease_ms>? AND binding=?",
                          (attempt, fence, now, self.binding)).fetchone()

    def _eligibility(self, db, row, now):
        attempt = row["attempt"]
        status = db.execute("""SELECT a.outcome,a.state,a.finalized_ms,a.t0,a.admission,c.payload,c.evidence,c.durable_ms,
                                     c.blocked,a.incident,a.provenance FROM v8_recovery_attempt a JOIN v8_recovery_candidate c
                              ON a.id=c.attempt WHERE a.id=?""", (attempt,)).fetchone()
        if (status is None or status["state"] != "terminal" or status["outcome"] != "fully_recovered" or status["blocked"]
                or status["durable_ms"] is None or not status["t0"] <= status["finalized_ms"] <= status["durable_ms"]
                <= status["t0"] + SLOTS[-1][1] or status["evidence"] != row["evidence"]):
            return "recovery_ineligible", None
        if db.execute("SELECT 1 FROM v8_recovery_recurrence WHERE attempt=?", (attempt,)).fetchone():
            return "recurrence", None
        admission = Remediation.model_validate_json(status["admission"])
        target = admission.target
        if (self.verifier.identity(target) != attempt
                or not self.verifier.authority.verify(admission, "remediation", target.scope, target.destination, now)):
            return "authorization_unavailable", None
        slots = db.execute("SELECT * FROM v8_recovery_slot WHERE attempt=? ORDER BY number", (attempt,)).fetchall()
        if len(slots) != len(SLOTS):
            return "invalid_checks", None
        checks = []
        for slot, (number, (opened, closed)) in zip(slots, enumerate(SLOTS)):
            if (slot["number"] != number or slot["status"] != "pass"
                    or (slot["opens_ms"], slot["closes_ms"]) != (status["t0"] + opened, status["t0"] + closed)
                    or slot["observed_commit_ms"] is None
                    or not slot["opens_ms"] <= slot["observed_commit_ms"] <= slot["closes_ms"]):
                return "invalid_checks", None
            observation = Observation.model_validate_json(slot["observation"])
            for record, role in zip((observation.sensor, observation.mitigation, observation.health), ("sensor", "mitigation", "health")):
                if record.target != target or record.slot != number or not self.verifier.authority.verify(
                        record, role, target.scope, target.destination, now):
                    return "authorization_unavailable", None
            checks.append({"slot": number, "outcome": "pass", "opens_ms": slot["opens_ms"], "closes_ms": slot["closes_ms"],
                           "durable_by_ms": slot["observed_commit_ms"], "observation": json.loads(slot["observation"])})
        evidence = {"policy": POLICY, "schema_version": 1, "attempt": attempt, "incident": status["incident"],
                    "authorization": json.loads(status["admission"]), "provenance": status["provenance"],
                    "outcome": status["outcome"], "finalized_ms": status["finalized_ms"], "checks": checks}
        if (status["payload"] != canonical_bytes(evidence)
                or self.verifier._tag([POLICY, "confirmation_evidence", evidence]) != row["evidence"]):
            return "evidence_mismatch", None
        return None, {"issuer": admission.issuer, "scope": target.scope, "authorization": admission.evidence,
                      "witness_ms": status["durable_ms"], "digest": row["evidence"]}

    def _decision(self, db, row, now, authorized):
        mode = db.execute("SELECT mode FROM v8_confirmation_config").fetchone()[0]
        if mode == "hold":
            return "security_hold", None
        if not self.enabled and mode != "drain":
            return "disabled", None
        if not authorized:
            return "registry_authorization_unavailable", None
        return self._eligibility(db, row, now)

    def _release(self, db, row, now, status, reason=None, receipt=None):
        encoded = canonical_bytes(asdict(receipt)).decode() if receipt is not None else None
        if (status, reason, encoded) != (row["status"], row["reason"], row["receipt"]):
            self._observe(db, row["attempt"], now, reason or status, asdict(receipt) if receipt is not None else None)
        db.execute("UPDATE v8_confirmation_outbox SET status=?,reason=?,receipt=?,lease_ms=0,due_ms=? WHERE attempt=?",
                   (status, reason, encoded, now + POLL, row["attempt"]))

    def step(self):
        claim = self._claim()
        if claim is None:
            return False
        attempt, evidence, fence, transactions, prior = claim
        try:
            view = self.transport.reconcile(attempt, evidence, transactions, prior)
        except ChainUnavailable:
            with self.verifier._write() as db:
                now = self.verifier._now(db)
                row = self._owned(db, attempt, fence, now) if now is not None else None
                if row:
                    self._release(db, row, now, "unresolved", row["reason"] if row["reason"] in LATCHED else "rpc_unavailable", prior)
            return True
        with self.verifier._write() as db:
            now = self.verifier._now(db)
            row = self._owned(db, attempt, fence, now) if now is not None else None
            if row is None:
                return True
            intent = self._advance(db, row, now, view, transactions, prior)
        if intent is not None:
            self._publish(attempt, fence, intent, view)
        return True

    def _advance(self, db, row, now, view, transactions, prior):
        attempt = row["attempt"]
        orphaned = prior is not None and view.prior_canonical is False
        if orphaned and view.height >= prior.block + HORIZON:
            self._release(db, row, now, "unresolved", "deep_reorganization", prior)
            return None
        if row["reason"] == "deep_reorganization":
            self._release(db, row, now, "unresolved", row["reason"], prior)
            return None
        if orphaned:
            self._observe(db, attempt, now, "orphaned_receipt", asdict(prior))
        if view.state in ("included", "reverted") and view.receipt is not None:
            depth = view.height - view.receipt.block + 1
            if view.state == "reverted":
                self._release(db, row, now, "failed" if depth >= DEPTH else "included", "transaction_reverted", view.receipt)
            else:
                self._release(db, row, now, "finalized" if depth >= DEPTH else "included", receipt=view.receipt)
            return None
        if view.state in ("conflict", "nonce_conflict") or row["reason"] in LATCHED:
            reason = row["reason"] if row["reason"] in LATCHED else "nonce_conflict" if view.state == "nonce_conflict" else "chain_conflict"
            self._release(db, row, now, "unresolved", reason, None if orphaned else prior)
            return None
        if prior is not None and not orphaned:
            self._release(db, row, now, "unresolved", "receipt_not_reconciled", prior)
            return None
        blocked, proof = self._decision(db, row, now, view.authorized)
        if blocked:
            self._release(db, row, now, "blocked", blocked)
            return None
        if (row["sends"] >= len(DELAYS) or row["first_send_ms"] is not None
                and now >= row["first_send_ms"] + BROADCAST_WINDOW):
            self._release(db, row, now, "unresolved", "broadcast_budget_exhausted")
            return None
        if now < row["next_send_ms"]:
            self._release(db, row, now, "submitted" if view.pending_hash else "ambiguous")
            return None
        current = transactions[-1] if transactions else None
        replacement = (view.pending_hash is not None and current is not None and view.pending_hash == current.hash
                       and len(transactions) == 1 and row["first_send_ms"] is not None
                       and now >= row["first_send_ms"] + REPLACEMENT_DELAY)
        replacement_ready = len(transactions) == 2 and view.pending_hash == transactions[0].hash
        if view.pending_hash is not None and not replacement and not replacement_ready:
            self._release(db, row, now, "submitted")
            return None
        if view.state not in {"clear", "pending"}:
            self._release(db, row, now, "unresolved", "chain_view_unavailable")
            return None
        if current is None or replacement:
            nonce = view.latest_nonce if current is None else current.nonce
            if current is None:
                # Hold a single outstanding nonce in this dedicated signer lane.
                if view.pending_nonce != nonce or db.execute("SELECT 1 FROM v8_confirmation_nonce WHERE nonce=?",
                                                            (nonce,)).fetchone():
                    self._release(db, row, now, "queued", "signer_nonce_busy")
                    return None
                db.execute("INSERT INTO v8_confirmation_nonce VALUES (?,?)", (nonce, attempt))
            fee = max(view.fee, (current.fee * 113 + 99) // 100) if replacement else view.fee
            signed = self.transport.prepare(attempt, row["evidence"], nonce, fee)
            if signed.nonce != nonce or signed.fee != fee:
                raise ValueError("Signed transaction does not match nonce reservation")
            db.execute("INSERT INTO v8_confirmation_transaction VALUES (?,?,?,?,?,?,?)",
                       (attempt, int(replacement), signed.hash, signed.nonce, signed.raw, signed.fee, now))
            self._release(db, row, now, "prepared", "fee_replacement_prepared" if replacement else None)
            return None
        expected_pending = current.nonce + int(replacement_ready)
        if view.latest_nonce != current.nonce or view.pending_nonce != expected_pending:
            self._release(db, row, now, "unresolved", "nonce_conflict")
            return None
        # This commit survives a loss of the next process at or after the external send boundary.
        db.execute("UPDATE v8_confirmation_outbox SET status='sending',receipt=NULL,reason=NULL,eligibility=?,sends=sends+1,"
                   "first_send_ms=coalesce(first_send_ms,?),next_send_ms=? WHERE attempt=?",
                   (canonical_bytes(proof).decode(), now, now + DELAYS[row["sends"]], attempt))
        self._observe(db, attempt, now, "send_intent", {"tx": current.hash, "authorization": proof})
        return current

    def _publish(self, attempt, fence, intent, view):
        with self.verifier._write() as db:
            now = self.verifier._now(db)
            row = self._owned(db, attempt, fence, now) if now is not None else None
            if row is None or row["status"] != "sending":
                return
            blocked, _ = self._decision(db, row, now, view.authorized)
            if blocked:
                self._release(db, row, now, "blocked", blocked)
                return
            # Recurrence, a mode change, and a competing send all serialize against this invocation.
            try:
                self.transport.publish(intent, attempt)
            except ChainUnavailable:
                self._release(db, row, now, "ambiguous", "submission_unknown")
            else:
                self._release(db, row, now, "submitted", "submission_acknowledged")

    async def run(self):
        while True:
            try:
                for _ in range(16):
                    if not await asyncio.to_thread(self.step):
                        break
            except sqlite3.OperationalError:
                LOG.warning("v8_confirmation_storage_busy")
            await asyncio.sleep(POLL / 1_000)
