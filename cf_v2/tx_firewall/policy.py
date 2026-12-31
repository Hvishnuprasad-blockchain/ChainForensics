"""Versioned V9 action recommendations over enrolled, trusted evidence."""

import re
from dataclasses import asdict, dataclass
from decimal import Decimal

from cf_v2.threat_score import CLASSES, VERSION as THREAT_VERSION
from cf_v2.tx_firewall.decoder import fixed_hex

VERSION = 'v9.policy.v1'
LEVELS = ('Low', 'Medium', 'High', 'Critical')
IDENTIFIER = re.compile(r'[A-Za-z0-9._~-]{1,255}')
TIERS = {
    'alert': 'AUTO', 'rate_limit': 'AUTO', 'block_transaction': 'AUTO', 'guardian_pause': 'AUTO',
    'revoke_approval': 'APPROVAL', 'broader_block': 'APPROVAL',
    'key_rotation': 'HUMAN-ONLY', 'move_funds': 'HUMAN-ONLY',
}
FAMILIES = frozenset(family for family, _ in CLASSES.values()) - {'benign'}


@dataclass(frozen=True, slots=True)
class Action:
    name: str
    targets: tuple[str, ...]
    revocation: str | None = None
    account: str | None = None
    spender: str | None = None
    token_id: str | None = None
    duration_seconds: int | None = None
    stop_at: int | None = None

    @classmethod
    def load(cls, data):
        if type(data) is not dict or 'targets' not in data or type(data['targets']) is not list:
            raise ValueError('Invalid action')
        targets = tuple(sorted(fixed_hex(address, 20) for address in data['targets']))
        action = cls(**(data | {'targets': targets}))
        if (action.name not in TIERS or not 1 <= len(targets) <= 32
                or len(set(targets)) != len(targets) or (action.name != 'broader_block' and len(targets) != 1)):
            raise ValueError('Invalid action scope')
        if action.name == 'revoke_approval':
            action._validate_revocation()
        elif any(getattr(action, field) is not None for field in ('revocation', 'account', 'spender', 'token_id')):
            raise ValueError('Unexpected revocation fields')
        if action.name == 'broader_block':
            if (type(action.duration_seconds) is not int or not 1 <= action.duration_seconds <= 900
                    or type(action.stop_at) is not int or not 0 < action.stop_at < 2**53):
                raise ValueError('Invalid broader block window')
        elif action.duration_seconds is not None or action.stop_at is not None:
            raise ValueError('Unexpected block window')
        return action

    def _validate_revocation(self):
        if self.revocation not in ('erc20_zero_allowance', 'erc721_clear_token', 'nft_disable_operator'):
            raise ValueError('Invalid revocation')
        for address in (self.account, self.spender):
            if fixed_hex(address, 20) != address:
                raise ValueError('Expected normalized revocation address')
        if self.revocation == 'erc721_clear_token':
            if (type(self.token_id) is not str or not re.fullmatch(r'0|[1-9][0-9]{0,77}', self.token_id)
                    or int(self.token_id) >= 2**256):
                raise ValueError('Invalid token ID')
        elif self.token_id is not None:
            raise ValueError('Unexpected token ID')

    def payload(self):
        return {key: list(value) if key == 'targets' else value
                for key, value in asdict(self).items() if value is not None}


@dataclass(frozen=True, slots=True)
class Recommendation:
    tier: str
    status: str
    reason: str


def incident_decision(action, family, revision, projection, now, expires, *, guardian_enrolled=False):
    """The projection is read from the enrolled V8 producer, never the action requester."""
    tier = TIERS[action.name]
    if not projection or projection.get('status') != 'scored':
        return Recommendation(tier, 'abstain', 'EVIDENCE_MISSING')
    if now >= expires or projection.get('revision_id') != revision:
        return Recommendation(tier, 'abstain', 'EVIDENCE_STALE')
    if (projection.get('formula_version') != THREAT_VERSION or projection.get('attack_class') != family
            or not projection.get('evidence')):
        return Recommendation(tier, 'abstain', 'EVIDENCE_UNVERIFIED')
    raw = projection.get('detection_confidence')
    level = projection.get('threat_level')
    if type(raw) not in (int, float, Decimal) or level not in LEVELS:
        return Recommendation(tier, 'abstain', 'EVIDENCE_UNVERIFIED')
    confidence = Decimal(str(raw))
    if not confidence.is_finite() or not 0 <= confidence <= 1:
        return Recommendation(tier, 'abstain', 'EVIDENCE_UNVERIFIED')
    high = level in ('High', 'Critical') and confidence >= Decimal('0.90')
    if action.name == 'alert':
        eligible = family in FAMILIES and level != 'Low' and confidence >= Decimal('0.70')
    elif action.name == 'guardian_pause':
        eligible = (guardian_enrolled and family in ('drain_pattern', 'key_compromise_indicator')
                    and level == 'Critical' and confidence >= Decimal('0.95'))
    elif tier == 'APPROVAL':
        eligible = high and family in ('unlimited_approval', 'drain_pattern')
    elif tier == 'HUMAN-ONLY':
        eligible = high and family in ('key_compromise_indicator', 'drain_pattern')
    else:
        eligible = False  # Deterministic firewall actions use the screened transaction decision.
    if action.stop_at is not None and not 0 < action.stop_at - now <= action.duration_seconds:
        return Recommendation(tier, 'abstain', 'ACTION_WINDOW_INVALID')
    if not eligible:
        return Recommendation(tier, 'abstain', 'POLICY_CONDITIONS_UNMET')
    return Recommendation(tier, 'advisory' if tier == 'HUMAN-ONLY' else 'recommended', 'MAPPING_MATCH')


def firewall_decision(action, decision, *, enabled, enrolled):
    if action not in ('block_transaction', 'rate_limit'):
        raise ValueError('Unsupported firewall action')
    if not enabled or not enrolled:
        return Recommendation('AUTO', 'abstain', 'ACTION_SCOPE_UNAUTHORIZED')
    if decision is None or decision.recommendation is None:
        return Recommendation('AUTO', 'abstain', 'EVIDENCE_MISSING')
    if action == 'rate_limit':
        eligible = any(match.reason == 'SOURCE_RATE_LIMIT' for match in decision.matches)
    else:
        eligible = decision.recommendation == 'block'
    return Recommendation('AUTO', 'recommended' if eligible else 'abstain',
                          'MAPPING_MATCH' if eligible else 'POLICY_CONDITIONS_UNMET')
