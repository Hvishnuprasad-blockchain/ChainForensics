"""Local authorization workflow with atomic, journaled single-use redemption."""

from contextlib import ExitStack, closing
from dataclasses import dataclass, field
from time import time
from types import MappingProxyType
from uuid import uuid4

from Crypto.PublicKey import ECC
from Crypto.Signature import eddsa

from cf_v2.canonical import canonical_bytes, parse_json
from cf_v2.gateway.auth import IDENTIFIER as SUBJECT, decode, encode
from cf_v2.tx_firewall.journal import JournalUnavailable
from cf_v2.tx_firewall.decoder import fixed_hex
from cf_v2.tx_firewall.policy import FAMILIES, IDENTIFIER, VERSION, Action, firewall_decision, incident_decision

TOKEN_LIFETIME = 300
AUDIENCE = 'chainforensics-v9-approval'
DOMAIN = b'ChainForensics V9 approval v1\x00'


class ApprovalError(ValueError):
    def __init__(self, reason, status=409):
        self.reason = reason
        self.status = status
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class ApprovalSigner:
    issuer: str
    private: object = field(repr=False)
    public: object = field(repr=False)

    @classmethod
    def from_seed(cls, issuer, seed):
        if not SUBJECT.fullmatch(issuer) or len(seed) != 32:
            raise ValueError('Invalid approval issuer configuration')
        private = ECC.construct(curve='Ed25519', seed=seed)
        return cls(issuer, private, private.public_key())

    def sign(self, claims):
        payload = canonical_bytes(claims)
        signature = eddsa.new(self.private, 'rfc8032').sign(DOMAIN + payload)
        return f'{encode(payload)}.{encode(signature)}'

    def verify(self, token):
        if type(token) is not str or len(token) > 8192 or token.count('.') != 1:
            raise ApprovalError('TOKEN_INVALID', 422)
        try:
            payload, signature = map(decode, token.split('.'))
            eddsa.new(self.public, 'rfc8032').verify(DOMAIN + payload, signature)
            claims = parse_json(payload)
            if canonical_bytes(claims) != payload or type(claims) is not dict:
                raise ValueError('Invalid claims')
            return claims
        except ValueError:
            raise ApprovalError('TOKEN_INVALID', 422) from None


@dataclass(frozen=True, slots=True)
class Enrollment:
    incident: str
    revision: str
    expires: int
    family: str
    action: Action
    approver: str | None

    @classmethod
    def load(cls, data):
        entry = cls(**(data | {'action': Action.load(data['action'])}))
        if (not IDENTIFIER.fullmatch(entry.incident) or not IDENTIFIER.fullmatch(entry.revision)
                or type(entry.expires) is not int or not 0 < entry.expires < 2**53
                or entry.family not in FAMILIES or (entry.approver is not None and not SUBJECT.fullmatch(entry.approver))):
            raise ValueError('Invalid action enrollment')
        if (entry.action.name in ('revoke_approval', 'broader_block')) != (entry.approver is not None):
            raise ValueError('Approval proposals require an exact enrolled approver')
        return entry


@dataclass(frozen=True, slots=True)
class FirewallEnrollment:
    action: str
    sender: str
    target: str

    @classmethod
    def load(cls, data):
        entry = cls(**data)
        if (entry.action not in ('block_transaction', 'rate_limit') or fixed_hex(entry.sender, 20) != entry.sender
                or fixed_hex(entry.target, 20) != entry.target):
            raise ValueError('Invalid enrolled firewall action')
        return entry


def _identifier():
    return uuid4().hex


class ApprovalWorkflow:
    def __init__(self, journal, projection, signer, *, policy_version, generation, enrollments,
                 operators, firewall=None, guardian_enrolled=False, clock=time):
        if type(generation) is not int or not 1 <= generation < 2**63 or not SUBJECT.fullmatch(policy_version):
            raise ValueError('Invalid policy version or generation')
        if not operators or any(not SUBJECT.fullmatch(operator) for operator in operators):
            raise ValueError('Invalid policy operators')
        if any(entry.approver in operators for entry in enrollments.values()):
            raise ValueError('Policy operators and approvers must be separately enrolled')
        self.journal = journal
        self.projection = projection
        self.signer = signer
        self.policy_version = policy_version
        self.generation = generation
        self.enrollments = MappingProxyType(dict(enrollments))
        self.operators = frozenset(operators)
        self.firewall = MappingProxyType(dict(firewall or {}))
        self.guardian_enrolled = guardian_enrolled
        self.clock = clock
        self.scope = {key: journal.scope[key] for key in ('deployment', 'chain_id', 'genesis')}
        self.fingerprint = journal._digest(canonical_bytes({
            'domain': 'v9.policy.configuration', 'schema': VERSION, 'version': policy_version, 'scope': self.scope,
            'issuer': signer.issuer, 'key': signer.public.export_key(format='raw').hex(),
            'enrollments': {key: self._entry_payload(value) for key, value in enrollments.items()},
            'firewall': {key: [item.action, item.sender, item.target] for key, item in self.firewall.items()},
            'operators': sorted(operators), 'guardian_enrolled': guardian_enrolled,
        }))

    @staticmethod
    def _entry_payload(entry):
        return {'incident': entry.incident, 'revision': entry.revision, 'expires': entry.expires,
                'family': entry.family, 'action': entry.action.payload(), 'approver': entry.approver}

    def initialize(self):
        self.journal.initialize()
        with self.journal._write() as db:
            self.journal._check_scope(db)
            db.execute('CREATE TABLE IF NOT EXISTS v9_policy_active (singleton INTEGER PRIMARY KEY '
                       'CHECK(singleton = 1), generation INTEGER NOT NULL, version TEXT UNIQUE NOT NULL, '
                       'fingerprint TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS v9_policy_versions (version TEXT PRIMARY KEY, '
                       'generation INTEGER UNIQUE NOT NULL, fingerprint TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS v9_policy_proposals (id TEXT PRIMARY KEY, '
                       'generation INTEGER NOT NULL, payload BLOB NOT NULL, digest TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS v9_policy_tokens (id TEXT PRIMARY KEY, proposal TEXT NOT NULL, '
                       'digest TEXT NOT NULL, issued_event TEXT NOT NULL, FOREIGN KEY(proposal) '
                       'REFERENCES v9_policy_proposals(id))')
            db.execute('CREATE TABLE IF NOT EXISTS v9_policy_consumed (token TEXT PRIMARY KEY, '
                       'proposal TEXT UNIQUE NOT NULL, intent TEXT UNIQUE NOT NULL)')
            current = db.execute('SELECT generation,version,fingerprint FROM v9_policy_active').fetchone()
            desired = (self.generation, self.policy_version, self.fingerprint)
            if current == desired:
                return
            if current is not None and (current[0] >= self.generation or current[1] == self.policy_version):
                raise ApprovalError('POLICY_VERSION_STALE')
            existing = db.execute('SELECT 1 FROM v9_policy_versions WHERE version=?',
                                  (self.policy_version,)).fetchone()
            if existing:
                raise ApprovalError('POLICY_VERSION_STALE')
            db.execute('INSERT INTO v9_policy_versions VALUES (?,?,?)',
                       (self.policy_version, self.generation, self.fingerprint))
            db.execute('INSERT OR REPLACE INTO v9_policy_active VALUES (1,?,?,?)', desired)
            self._audit(db, 'policy_activated', 'enrollment', generation=self.generation,
                        configuration_digest=self.fingerprint)

    def _active(self, db):
        self.journal._check_scope(db)
        if db.execute('SELECT generation,version,fingerprint FROM v9_policy_active').fetchone() != (
                self.generation, self.policy_version, self.fingerprint):
            raise ApprovalError('POLICY_VERSION_STALE')

    def _audit(self, db, event, actor, **details):
        self.journal._capacity()
        position, previous, payload = db.execute(
            'SELECT position,digest,payload FROM v9_decisions ORDER BY position DESC LIMIT 1').fetchone() or (0, None, None)
        if payload is not None and self.journal._digest(payload) != previous:
            raise JournalUnavailable('Journal head verification failed')
        identity = _identifier()
        record = {
            'correlation': identity, 'domain': 'v9.policy.decision', 'schema': 1, 'position': position + 1,
            'previous': previous, 'scope': self.journal.scope, 'timestamp_ns': self.journal.clock(),
            'mode': self.journal.scope['mode'], 'policy_version': self.policy_version, 'action': event, 'actor': actor,
            'anchor_status': 'unanchored', 'durability': 'durable_local', 'enforcement_outcome': 'observed_only',
            **details,
        }
        raw = canonical_bytes(record)
        db.execute('INSERT INTO v9_decisions VALUES (?,?,?,?)', (position + 1, identity, self.journal._digest(raw), raw))
        return identity

    def _projection(self, entry):
        if self.projection is None or not self.projection.healthy:
            return None
        return self.projection.get(entry.incident)

    def _evaluate(self, entry, projection, now):
        return incident_decision(entry.action, entry.family, entry.revision, projection, now, entry.expires,
                                 guardian_enrolled=self.guardian_enrolled)

    def assess(self, key, actor):
        self.check_operator(actor)
        entry = self.enrollments.get(key)
        if entry is None:
            raise ApprovalError('ENROLLMENT_UNKNOWN', 404)
        projection = self._projection(entry)
        with self.journal._write() as db:
            self._active(db)
            recommendation = self._evaluate(entry, projection, int(self.clock()))
            public = {'tier': recommendation.tier, 'status': recommendation.status, 'reason': recommendation.reason,
                      'incident': entry.incident, 'revision': entry.revision, 'action': entry.action.payload(),
                      'execution': 'disabled'}
            audit = self._audit(db, 'policy_assessed', actor, decision=public,
                                source_evidence=projection.get('evidence') if projection else None)
            if recommendation.tier != 'APPROVAL' or recommendation.status != 'recommended':
                return public | {'decision_id': audit}
            proposal = public | {'scope': self.scope, 'policy_version': self.policy_version, 'enrollment': key,
                                 'approver': entry.approver, 'expires': entry.expires}
            raw = canonical_bytes(proposal)
            digest = self.journal._digest(raw)
            identity = digest.split(':', 1)[1]
            db.execute('INSERT OR IGNORE INTO v9_policy_proposals VALUES (?,?,?,?)',
                       (identity, self.generation, raw, digest))
            self._audit(db, 'proposal_recorded', actor, proposal=identity, proposal_digest=digest)
            return public | {'proposal_id': identity}

    def _proposal(self, db, identity):
        row = db.execute('SELECT generation,payload,digest FROM v9_policy_proposals WHERE id=?',
                         (identity,)).fetchone()
        if row is None:
            raise ApprovalError('PROPOSAL_UNKNOWN', 404)
        if row[0] != self.generation:
            raise ApprovalError('POLICY_VERSION_STALE')
        if self.journal._digest(row[1]) != row[2] or row[2].split(':', 1)[1] != identity:
            raise JournalUnavailable('Proposal verification failed')
        return parse_json(row[1]) | {'proposal_id': identity, 'display_digest': row[2]}

    def _status(self, db, identity):
        return db.execute('SELECT 1 FROM v9_policy_consumed WHERE proposal=?', (identity,)).fetchone() is not None

    def _consumed(self, db, identity, name, mismatch):
        self._active(db)
        proposal = self._proposal(db, identity)
        use = db.execute('SELECT token,intent FROM v9_policy_consumed WHERE proposal=?', (identity,)).fetchone()
        if use is None:
            raise ApprovalError('APPROVAL_NOT_CONSUMED', 403)
        intent = self._decision(db, use[1])
        if (intent.get('token_id') != use[0] or intent.get('proposal') != identity
                or intent.get('actor') != proposal['approver'] or intent.get('action') != 'approval_consumed'
                or intent.get('action_details') != proposal['action'] or proposal['action']['name'] != name):
            raise ApprovalError(mismatch, 403)
        return self.enrollments[proposal['enrollment']], use[0]

    def _revalidate_consumed(self, db, identity, entry, token, evidence):
        self._active(db)
        now = int(self.clock())
        result = self._evaluate(entry, evidence, now)
        if result.status != 'recommended':
            raise ApprovalError(result.reason)
        issued = db.execute('SELECT issued_event FROM v9_policy_tokens WHERE id=? AND proposal=?',
                            (token, identity)).fetchone()
        if issued is None or self._decision(db, issued[0])['expires'] <= now:
            raise ApprovalError('TOKEN_EXPIRED')
        return now

    def view(self, identity, actor, *, operator=False):
        with closing(self.journal._connect()) as db:
            db.execute('BEGIN')
            self._active(db)
            proposal = self._proposal(db, identity)
            if operator:
                self.check_operator(actor)
            elif actor != proposal['approver']:
                raise ApprovalError('APPROVER_UNAUTHORIZED', 403)
            return proposal | {'consumed': self._status(db, identity)}

    def check_operator(self, actor):
        if actor not in self.operators:
            raise ApprovalError('OPERATOR_UNAUTHORIZED', 403)

    def _decision(self, db, identity):
        row = db.execute('SELECT payload,digest FROM v9_decisions WHERE decision_id=?', (identity,)).fetchone()
        if row is None:
            raise ApprovalError('DECISION_UNKNOWN', 404)
        if self.journal._digest(row[0]) != row[1]:
            raise JournalUnavailable('Decision verification failed')
        record = parse_json(row[0])
        if record.get('scope') != self.journal.scope or record.get('correlation') != identity:
            raise JournalUnavailable('Decision scope mismatch')
        return record | {'digest': row[1]}

    def decision(self, identity, actor):
        self.check_operator(actor)
        with closing(self.journal._connect()) as db:
            db.execute('BEGIN')
            self._active(db)
            return self._decision(db, identity)

    def assess_firewall(self, key, identity, actor):
        from types import SimpleNamespace

        self.check_operator(actor)
        entry = self.firewall.get(key)
        if entry is None:
            raise ApprovalError('ENROLLMENT_UNKNOWN', 404)
        with self.journal._write() as db:
            self._active(db)
            evidence = self._decision(db, identity)
            enrolled = (evidence.get('domain') == 'v9.firewall.decision'
                        and evidence.get('actor') == entry.sender and evidence.get('target') == entry.target)
            decision = SimpleNamespace(recommendation=evidence.get('recommendation'), matches=tuple(
                SimpleNamespace(reason=match['reason']) for match in evidence.get('matches', ())))
            result = firewall_decision(entry.action, decision, enabled=True, enrolled=enrolled)
            public = {'tier': result.tier, 'status': result.status, 'reason': result.reason,
                      'action': entry.action, 'target': entry.target, 'source_decision': identity,
                      'execution': 'disabled'}
            audit = self._audit(db, 'policy_assessed', actor, decision=public, source_digest=evidence['digest'])
            return public | {'decision_id': audit}

    def _claims(self, proposal, actor, now, expiration, token_id):
        return {
            'iss': self.signer.issuer, 'aud': AUDIENCE, 'sub': actor, 'iat': now, 'exp': expiration,
            'jti': token_id, 'proposal_id': proposal['proposal_id'], 'display_digest': proposal['display_digest'],
            'scope': self.scope, 'policy_version': self.policy_version, 'generation': self.generation,
            'action': proposal['action'], 'incident': proposal['incident'], 'revision': proposal['revision'],
        }

    def _read_projection(self, identity, actor):
        try:
            proposal = self.view(identity, actor)
        except ApprovalError:
            return None  # Recheck under the write boundary and record a redacted rejection.
        return self._projection(self.enrollments[proposal['enrollment']])

    def issue(self, identity, actor, display_digest):
        return self._transition(identity, actor, display_digest, 'issue')

    def confirm(self, identity, actor, display_digest, token):
        return self._transition(identity, actor, display_digest, 'confirm', token)

    def _transition(self, identity, actor, display_digest, operation, token=None):
        projection = self._read_projection(identity, actor) if operation == 'issue' else None
        claims = None
        token_fault = None
        if operation == 'confirm':
            try:
                claims = self.signer.verify(token)
            except ApprovalError as fault:
                token_fault = fault
        # Exiting the journal context commits before the evidence reservation is released.
        with ExitStack() as evidence, self.journal._write() as db:
            self._active(db)
            try:
                proposal = self._proposal(db, identity)
                if actor != proposal['approver']:
                    raise ApprovalError('APPROVER_UNAUTHORIZED', 403)
                entry = self.enrollments[proposal['enrollment']]
                if operation == 'confirm' and self.projection is not None:
                    projection = evidence.enter_context(self.projection.fenced(entry.incident))
                now = int(self.clock())
                decision = self._evaluate(entry, projection, now)
                if decision.status != 'recommended':
                    raise ApprovalError(decision.reason)
                if display_digest != proposal['display_digest']:
                    raise ApprovalError('DISPLAY_MISMATCH', 422)
                if operation == 'issue':
                    result = self._issue(db, proposal, actor, entry, now)
                else:
                    if token_fault is not None:
                        raise token_fault
                    result = self._confirm(db, proposal, actor, claims, now)
            except ApprovalError as fault:
                self._audit(db, 'approval_rejected', actor, proposal=identity, reason=fault.reason)
                rejected = fault
            else:
                rejected = None
        if rejected:
            raise rejected
        return result

    def _issue(self, db, proposal, actor, entry, now):
        identity = proposal['proposal_id']
        if self._status(db, identity):
            raise ApprovalError('APPROVAL_ALREADY_CONSUMED')
        expiration = min(now + TOKEN_LIFETIME, entry.expires, entry.action.stop_at or entry.expires)
        token_id = _identifier()
        claims = self._claims(proposal, actor, now, expiration, token_id)
        token = self.signer.sign(claims)
        digest = self.journal._digest(canonical_bytes(claims))
        audit = self._audit(db, 'approval_token_issued', actor, proposal=identity, token_id=token_id,
                            claims_digest=digest, expires=expiration)
        db.execute('INSERT INTO v9_policy_tokens VALUES (?,?,?,?)', (token_id, identity, digest, audit))
        return {'token': token, 'expires': expiration}

    def _confirm(self, db, proposal, actor, claims, now):
        issued, expires, token_id = (claims.get(key) for key in ('iat', 'exp', 'jti'))
        if (not all(type(value) is int for value in (issued, expires))
                or type(token_id) is not str or len(token_id) != 32 or not IDENTIFIER.fullmatch(token_id)):
            raise ApprovalError('TOKEN_INVALID', 422)
        if issued > now or not 0 < expires - issued <= TOKEN_LIFETIME or now >= expires:
            raise ApprovalError('TOKEN_EXPIRED')
        expected = self._claims(proposal, actor, issued, expires, token_id)
        if canonical_bytes(claims) != canonical_bytes(expected):
            raise ApprovalError('TOKEN_BINDING_MISMATCH', 422)
        identity = proposal['proposal_id']
        row = db.execute('SELECT proposal,digest FROM v9_policy_tokens WHERE id=?', (token_id,)).fetchone()
        if row != (identity, self.journal._digest(canonical_bytes(expected))):
            raise ApprovalError('TOKEN_NOT_ISSUED', 422)
        if self._status(db, identity):
            raise ApprovalError('APPROVAL_ALREADY_CONSUMED')
        self._audit(db, 'approval_confirmed', actor, proposal=identity, token_id=token_id)
        intent = self._audit(db, 'approval_consumed', actor, proposal=identity, token_id=token_id,
                             intent_status='execution_disabled', action_details=proposal['action'])
        db.execute('INSERT INTO v9_policy_consumed VALUES (?,?,?)', (token_id, identity, intent))
        return {'status': 'consumed', 'intent_id': intent, 'execution': 'disabled'}

    def delivery(self, identity, actor, result):
        self.check_operator(actor)
        with self.journal._write() as db:
            self._active(db)
            self._proposal(db, identity)
            self._audit(db, 'approval_delivery', actor, proposal=identity, channel='telegram', status=result)
