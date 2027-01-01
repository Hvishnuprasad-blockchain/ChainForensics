"""Read-only, deployment-scoped V8 recovery status for the protected gateway."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from cf_v2.gateway.policy import Route

RECOVERY_ROUTE = Route("/api/v2/incidents/{incident_id}/recovery", permission="operate", schema="empty", deadline=2)


class RecoveryView:
    def __init__(self, path, scope):
        path = Path(path)
        if not path.is_absolute() or not path.is_file() or not scope or len(scope) > 255:
            raise ValueError("Recovery view requires an existing store and deployment scope")
        self.uri, self.scope = path.resolve().as_uri() + "?mode=ro", scope

    def get(self, incident):
        with closing(sqlite3.connect(self.uri, uri=True, timeout=1)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            attempts = db.execute("""SELECT a.id,a.state,a.outcome,a.reason,a.finalized_ms,c.evidence,c.durable_ms,c.blocked,
                       o.status AS confirmation_status,o.reason AS confirmation_reason,o.receipt,o.eligibility,
                       (SELECT mode FROM v8_confirmation_config) mode
                       FROM v8_recovery_attempt a LEFT JOIN v8_recovery_candidate c ON c.attempt=a.id
                       LEFT JOIN v8_confirmation_outbox o ON o.attempt=a.id WHERE a.scope=? AND a.incident=?
                       ORDER BY a.t0 DESC,a.id LIMIT 100""", (self.scope, incident)).fetchall()
            if not attempts:
                linked = db.execute("SELECT previous FROM v8_recovery_recurrence WHERE scope=? AND incident=?",
                                    (self.scope, incident)).fetchone()
                return {"incident_id": incident, "recurrence_of": linked[0], "attempts": []} if linked else None
            return {"incident_id": incident, "attempts": [self._attempt(db, row) for row in attempts]}

    @staticmethod
    def _attempt(db, row):
        attempt = row["id"]
        checks = []
        for item in db.execute("SELECT number,status,opens_ms,closes_ms,acquisitions,reason,observed_commit_ms,observation "
                               "FROM v8_recovery_slot WHERE attempt=? ORDER BY number", (attempt,)):
            check = dict(item)
            observation = check.pop("observation")
            if observation is not None:
                decoded = json.loads(observation)
                check["evidence_references"] = {role: decoded[role]["evidence"] for role in ("sensor", "mitigation", "health")}
            checks.append(check)
        linked = [item[0] for item in db.execute("SELECT incident FROM v8_recovery_recurrence WHERE attempt=? ORDER BY incident",
                                                (attempt,))]
        cause = row["reason"] or row["blocked"]
        confirmation_reason = row["confirmation_reason"]
        if row["evidence"] is None:
            eligibility = "ineligible"
        elif row["blocked"] or linked or row["mode"] == "hold" or row["confirmation_status"] in {"blocked", "failed", "unresolved"}:
            eligibility = "blocked"
        elif row["durable_ms"] is None:
            eligibility = "pending_commit_witness"
        else:
            eligibility = "authorized_at_last_check" if row["eligibility"] else "pending_authorization"
        if linked:
            confirmation_reason = "recurrence"
        elif row["mode"] == "hold" and eligibility == "blocked" and not cause:
            confirmation_reason = "security_hold"
        return {"attempt_id": attempt, "verification_status": row["state"], "checks": checks,
                "recovery_outcome": row["outcome"], "operational_status": "unresolved" if cause else row["state"],
                "operational_reason": cause, "finalized_verification_ms": row["finalized_ms"], "linked_incidents": linked,
                "confirmation": {"eligibility": eligibility, "status": row["confirmation_status"] or "unconfigured",
                                 "reason": confirmation_reason or row["blocked"], "evidence": row["evidence"],
                                 "receipt": json.loads(row["receipt"]) if row["receipt"] else None}}
