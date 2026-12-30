"""Deterministic V9 recommendations. Evaluation never dispatches a transaction."""

from dataclasses import dataclass
from types import MappingProxyType, SimpleNamespace

from cf_v2.tx_firewall.decoder import fixed_hex
from cf_v2.wallet_detectors import WalletDetectors

UINT256_MAX = 2**256 - 1
ROLES = ('target', 'spender', 'recipient')
ORDER = (
    ('FW01', 'DENYLIST_MATCH', 'block'),
    ('FW02', 'TARGET_NOT_ALLOWLISTED', 'block'),
    ('FW02', 'SPENDER_NOT_ALLOWLISTED', 'block'),
    ('FW02', 'RECIPIENT_NOT_ALLOWLISTED', 'block'),
    ('FW03', 'UNLIMITED_ALLOWANCE_UNKNOWN', 'block'),
    ('FW03', 'UNLIMITED_OPERATOR_UNKNOWN', 'block'),
    ('FW04', 'OVERSIZED_ALLOWANCE_UNKNOWN', 'block'),
    ('FW05', 'LOOKALIKE_RECIPIENT', 'warn'),
    ('FW06', 'NATIVE_VALUE_LIMIT', 'block'),
    ('FW06', 'TOKEN_VALUE_LIMIT', 'block'),
    ('FW07', 'SOURCE_RATE_LIMIT', 'block'),
    ('FW08', 'SIMULATION_REVERT', 'warn'),
    ('FW08', 'SIMULATION_NEGATIVE_RESULT', 'warn'),
    ('FW08', 'SIMULATION_INCONCLUSIVE', 'warn'),
    ('FW00', 'NO_RULE_MATCH', 'allow'),
)
PRECEDENCE = {row[1]: index for index, row in enumerate(ORDER)}
SEVERITY = {'allow': 0, 'warn': 1, 'block': 2}


def _integer(value, minimum=0, maximum=UINT256_MAX):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError('Invalid exact integer in rule configuration')
    return value


def _addresses(values):
    if type(values) is not list:
        raise ValueError('Expected an address list')
    return frozenset(fixed_hex(value, 20) for value in values)


def _role_lists(data):
    if type(data) is not dict or data.keys() - set(ROLES):
        raise ValueError('Invalid role list')
    return MappingProxyType({role: _addresses(data.get(role, [])) for role in ROLES})


def _address_map(data, parse):
    result = {}
    for address, value in data.items():
        normalized = fixed_hex(address, 20)
        if normalized in result:
            raise ValueError('Duplicate normalized address')
        result[normalized] = parse(value)
    return MappingProxyType(result)


class V6References:
    """Read-only adapter for deployment-scoped V6 address book and recent-peer snapshots."""

    def __init__(self, prefix, suffix, references):
        prefix, suffix = _integer(prefix, 2, 20), _integer(suffix, 2, 20)
        if prefix + suffix >= 40:
            raise ValueError('V6 prefix and suffix overlap')
        self._detector = WalletDetectors(SimpleNamespace(prefix=prefix, suffix=suffix, contracts={}), None)
        self._references = _address_map(references, self._snapshot)

    @staticmethod
    def _snapshot(entry):
        if type(entry) is not dict or entry.keys() != {'address_book', 'recent'}:
            raise ValueError('Expected a committed V6 reference snapshot')
        return _addresses(entry['address_book']) | _addresses(entry['recent'])

    def match(self, sender, recipient):
        references = self._references.get(sender)
        if references is None:
            return False, None
        return True, None if recipient in references else self._detector.lookalike(recipient, references)


@dataclass(frozen=True, slots=True)
class RulePolicy:
    version: str
    allow: MappingProxyType
    deny: MappingProxyType
    strict: frozenset[str]
    allowance_caps: MappingProxyType
    native_limit: int
    token_limits: MappingProxyType
    rate_limit: int
    simulation: str
    references: V6References

    @classmethod
    def load(cls, data):
        expected = {'version', 'allow', 'deny', 'strict', 'allowance_caps', 'native_limit', 'token_limits',
                    'rate_limit', 'simulation', 'v6'}
        if type(data) is not dict or data.keys() != expected:
            raise ValueError('Invalid rule policy fields')
        version, strict, sim, v6 = (data[key] for key in ('version', 'strict', 'simulation', 'v6'))
        if (type(version) is not str or not 1 <= len(version) <= 64 or not version.isprintable()
                or type(strict) is not list or set(strict) - set(ROLES) or sim not in ('off', 'optional', 'required')
                or type(v6) is not dict or v6.keys() != {'prefix', 'suffix', 'references'}):
            raise ValueError('Invalid rule policy settings')
        return cls(version, _role_lists(data['allow']), _role_lists(data['deny']), frozenset(strict),
                   _address_map(data['allowance_caps'], _integer), _integer(data['native_limit']),
                   _address_map(data['token_limits'], _integer), _integer(data['rate_limit'], 1, 2**31 - 1),
                   sim, V6References(v6['prefix'], v6['suffix'], v6['references']))


@dataclass(frozen=True, slots=True)
class Match:
    rule: str
    reason: str
    verdict: str
    role: str = ''
    address: str = ''
    reference: str = ''


@dataclass(frozen=True, slots=True)
class Assessment:
    recommendation: str | None
    primary_reason: str | None
    matches: tuple[Match, ...]
    faults: tuple[str, ...]


def evaluate(policy, tx, call, *, rate_count=None, allowance=None, simulation=None, faults=()):
    """Combine independently known matches and explicit incomplete evidence."""
    faults = set(faults)
    hits = []

    def hit(reason, role='', address='', reference=''):
        hits.append(Match(*ORDER[PRECEDENCE[reason]], role, address, reference))

    if policy is None:
        faults.add('POLICY_UNAVAILABLE')
    elif tx is not None:
        _evaluate_rules(policy, tx, call, rate_count, allowance, simulation, faults, hit)
    elif not faults:
        faults.add('SUBMISSION_UNAVAILABLE')
    if not hits and not faults:
        hit('NO_RULE_MATCH')
    hits.sort(key=lambda item: (PRECEDENCE[item.reason], item.role, item.address))
    primary = max(hits, key=lambda item: SEVERITY[item.verdict], default=None)
    return Assessment(primary.verdict if primary else None, primary.reason if primary else None,
                      tuple(hits), tuple(sorted(faults)))


def _evaluate_rules(policy, tx, call, rate_count, allowance, simulation, faults, hit):
    args = dict(call.arguments) if call is not None else {}
    roles = {'target': tx.target, 'spender': args.get('spender', args.get('operator')),
             'recipient': args.get('recipient')}
    for role, address in roles.items():
        if address in policy.deny[role]:
            hit('DENYLIST_MATCH', role, address)
        if address is not None and role in policy.strict and address not in policy.allow[role]:
            hit(f'{role.upper()}_NOT_ALLOWLISTED', role, address)
    spender, recipient = roles['spender'], roles['recipient']
    if tx.value > policy.native_limit:
        hit('NATIVE_VALUE_LIMIT', 'target', tx.target)
    if rate_count is None:
        faults.add('RATE_UNAVAILABLE')
    elif rate_count > policy.rate_limit:
        hit('SOURCE_RATE_LIMIT', 'sender', tx.sender)
    if call is None:
        faults.add('INTERACTION_UNAVAILABLE')
    else:
        if recipient is not None:
            ready, reference = policy.references.match(tx.sender, recipient)
            if not ready:
                faults.add('LOOKALIKE_REFERENCES_UNAVAILABLE')
            elif reference:
                hit('LOOKALIKE_RECIPIENT', 'recipient', recipient, reference)
        if call.standard in ('erc20', 'erc1155') and call.operation in ('transfer', 'transferFrom', 'safeTransferFrom'):
            cap = policy.token_limits.get(tx.target)
            if cap is None:
                faults.add('TOKEN_LIMIT_UNAVAILABLE')
            elif args['amount'] > cap:
                hit('TOKEN_VALUE_LIMIT', 'target', tx.target)
        if spender is not None and spender not in policy.allow['spender'] and spender not in policy.deny['spender']:
            if args.get('approved') is True:
                hit('UNLIMITED_OPERATOR_UNKNOWN', 'spender', spender)
            if call.standard == 'erc20':
                amount = args.get('amount') if call.operation == 'approve' else allowance
                if amount is None:
                    faults.add('ALLOWANCE_UNAVAILABLE')
                elif amount == UINT256_MAX:
                    hit('UNLIMITED_ALLOWANCE_UNKNOWN', 'spender', spender)
                elif amount > 0:
                    cap = policy.allowance_caps.get(tx.target)
                    if cap is None:
                        faults.add('ALLOWANCE_LIMIT_UNAVAILABLE')
                    elif amount > cap:
                        hit('OVERSIZED_ALLOWANCE_UNKNOWN', 'spender', spender)
    if policy.simulation != 'off':
        status = simulation.status if simulation else 'unavailable'
        if status == 'reverted':
            hit('SIMULATION_REVERT')
        elif status == 'false':
            hit('SIMULATION_NEGATIVE_RESULT')
        elif status != 'success':
            if policy.simulation == 'required':
                faults.add('SIMULATION_REQUIRED')
            else:
                hit('SIMULATION_INCONCLUSIVE')
