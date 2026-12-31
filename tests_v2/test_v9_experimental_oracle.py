"""Independent verdict cases for the retained V9 experimental scope."""

from dataclasses import replace
from itertools import product

import pytest

from cf_v2.tx_firewall.rules import RulePolicy, evaluate
from cf_v2.tx_firewall.simulation import Simulation
from tests_v2.test_v9_rules import GENESIS, NATIVE, TARGET, TX, policy_config


TARGET_CASES = (
    ('unrestricted', {}, None),
    ('excluded', {'strict': ['target']}, 'TARGET_NOT_ALLOWLISTED'),
    ('allowed', {'strict': ['target'], 'allow': {'target': [TARGET]}}, None),
    ('denied', {'allow': {'target': [TARGET]}, 'deny': {'target': [TARGET]}}, 'DENYLIST_MATCH'),
)
VALUE_CASES = ((0, None), (10, None), (11, 'NATIVE_VALUE_LIMIT'))
RATE_CASES = ((1, None), (4, None), (5, 'SOURCE_RATE_LIMIT'))
SIMULATION_CASES = (
    ('off', None, None, ()),
    ('optional', 'reverted', 'SIMULATION_REVERT', ()),
    ('optional', 'false', 'SIMULATION_NEGATIVE_RESULT', ()),
    ('optional', 'unavailable', 'SIMULATION_INCONCLUSIVE', ()),
    ('required', 'unavailable', None, ('SIMULATION_REQUIRED',)),
)
CASES = tuple(product(TARGET_CASES, VALUE_CASES, RATE_CASES, SIMULATION_CASES))


@pytest.mark.parametrize(('target', 'value', 'rate', 'sim'), CASES, ids=[
    f'{target[0]}-value{value[0]}-rate{rate[0]}-{sim[0]}-{sim[1]}'
    for target, value, rate, sim in CASES
])
def test_independent_native_verdict(target, value, rate, sim):
    """Derive expected outcomes from specified boundary rows, independent of the evaluator."""
    _, enrollment, target_block = target
    amount, value_block = value
    count, rate_block = rate
    mode, status, warning, expected_faults = sim
    blockers = tuple(item for item in (target_block, value_block, rate_block) if item)
    reasons = blockers + ((warning,) if warning else ())
    if blockers:
        expected = 'block'
    elif warning:
        expected = 'warn'
    elif expected_faults:
        expected = None
    else:
        expected, reasons = 'allow', ('NO_RULE_MATCH',)

    policy = RulePolicy.load(policy_config(**enrollment, simulation=mode))
    actual = evaluate(policy, replace(TX, value=amount), NATIVE, rate_count=count,
                      simulation=Simulation(status, GENESIS) if status else None)
    assert actual.recommendation == expected
    assert tuple(match.reason for match in actual.matches) == reasons
    assert actual.primary_reason == (reasons[0] if reasons else None)
    assert actual.faults == expected_faults

