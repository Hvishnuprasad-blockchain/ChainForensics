from decimal import Decimal
from types import SimpleNamespace

import pytest

from cf_v2.threat_score import calculate
from cf_v2.tx_firewall.policy import Action, firewall_decision, incident_decision

TARGET = '0x' + '87' * 20
ACCOUNT = '0x' + '12' * 20
SPENDER = '0x' + '43' * 20
REVISION = 'verified-v8-revision'
ACTION_FIELDS = {
    'revoke_approval': {'revocation': 'erc20_zero_allowance', 'account': ACCOUNT, 'spender': SPENDER},
    'broader_block': {'duration_seconds': 900, 'stop_at': 1000},
}


def action(name, **changes):
    return Action.load({'name': name, 'targets': [TARGET]} | ACTION_FIELDS.get(name, {}) | changes)


def evidence(family, level, confidence, **changes):
    return {
        'status': 'scored', 'formula_version': 'v8.threat.v1', 'revision_id': REVISION, 'attack_class': family,
        'threat_level': level, 'detection_confidence': Decimal(confidence), 'evidence': {'position': 1},
    } | changes


@pytest.mark.parametrize(('name','family','level','confidence','guardian','tier','status'), [
    ('alert','drain_pattern','Medium','0.70',False,'AUTO','recommended'),
    ('alert','drain_pattern','High','0.6999',False,'AUTO','abstain'),
    ('alert','port_scan','Low','0.99',False,'AUTO','abstain'),
    ('alert','unknown','High','0.99',False,'AUTO','abstain'),
    ('guardian_pause','drain_pattern','Critical','0.95',True,'AUTO','recommended'),
    ('guardian_pause','key_compromise_indicator','Critical','0.95',False,'AUTO','abstain'),
    ('guardian_pause','key_compromise_indicator','High','0.99',True,'AUTO','abstain'),
    ('guardian_pause','key_compromise_indicator','Critical','0.9499',True,'AUTO','abstain'),
    ('guardian_pause','unlimited_approval','Critical','0.99',True,'AUTO','abstain'),
    ('revoke_approval','unlimited_approval','High','0.90',False,'APPROVAL','recommended'),
    ('revoke_approval','drain_pattern','Critical','0.90',False,'APPROVAL','recommended'),
    ('revoke_approval','drain_pattern','Medium','1',False,'APPROVAL','abstain'),
    ('revoke_approval','drain_pattern','Critical','0.8999',False,'APPROVAL','abstain'),
    ('revoke_approval','key_compromise_indicator','Critical','1',False,'APPROVAL','abstain'),
    ('broader_block','drain_pattern','High','0.90',False,'APPROVAL','recommended'),
    ('broader_block','unlimited_approval','Critical','0.90',False,'APPROVAL','recommended'),
    ('key_rotation','key_compromise_indicator','High','0.90',False,'HUMAN-ONLY','advisory'),
    ('move_funds','drain_pattern','Critical','0.90',False,'HUMAN-ONLY','advisory'),
    ('move_funds','drain_pattern','High','0.8999',False,'HUMAN-ONLY','abstain'),
    ('key_rotation','unlimited_approval','Critical','1',False,'HUMAN-ONLY','abstain'),
    ('rate_limit','drain_pattern','Critical','1',False,'AUTO','abstain'),
    ('block_transaction','drain_pattern','Critical','1',False,'AUTO','abstain'),
])
def test_incident_policy_matrix(name, family, level, confidence, guardian, tier, status):
    actual = incident_decision(action(name), family, REVISION, evidence(family, level, confidence),
                               100, 200, guardian_enrolled=guardian)
    assert (actual.tier, actual.status) == (tier, status)
    assert actual.reason == ('POLICY_CONDITIONS_UNMET' if status == 'abstain' else 'MAPPING_MATCH')


@pytest.mark.parametrize(('changes','reason'), [
    ({'status': 'unscored'}, 'EVIDENCE_MISSING'),
    ({'revision_id': 'new'}, 'EVIDENCE_STALE'),
    ({'detection_confidence': None}, 'EVIDENCE_UNVERIFIED'),
    ({'detection_confidence': True}, 'EVIDENCE_UNVERIFIED'),
    ({'detection_confidence': Decimal('NaN')}, 'EVIDENCE_UNVERIFIED'),
    ({'detection_confidence': Decimal('1.01')}, 'EVIDENCE_UNVERIFIED'),
    ({'formula_version': 'other'}, 'EVIDENCE_UNVERIFIED'),
    ({'attack_class': 'unlimited_approval'}, 'EVIDENCE_UNVERIFIED'),
    ({'evidence': None}, 'EVIDENCE_UNVERIFIED'),
    ({'threat_level': 'Unknown'}, 'EVIDENCE_UNVERIFIED'),
])
def test_explicit_evidence_abstention(changes, reason):
    decision = incident_decision(action('alert'), 'drain_pattern', REVISION,
                                evidence('drain_pattern', 'High', '0.9', **changes), 10, 11)
    assert decision.status == 'abstain' and decision.reason == reason


@pytest.mark.parametrize(('name','verdict','reason','enabled','enrolled','expected'), [
    ('block_transaction','block','DENYLIST_MATCH',True,True,'MAPPING_MATCH'),
    ('block_transaction','warn','SIMULATION_REVERT',True,True,'POLICY_CONDITIONS_UNMET'),
    ('block_transaction','block','DENYLIST_MATCH',False,True,'ACTION_SCOPE_UNAUTHORIZED'),
    ('block_transaction','block','DENYLIST_MATCH',True,False,'ACTION_SCOPE_UNAUTHORIZED'),
    ('rate_limit','block','SOURCE_RATE_LIMIT',True,True,'MAPPING_MATCH'),
    ('rate_limit','block','DENYLIST_MATCH',True,True,'POLICY_CONDITIONS_UNMET'),
    ('rate_limit',None,None,True,True,'EVIDENCE_MISSING'),
])
def test_firewall_auto_is_scoped(name, verdict, reason, enabled, enrolled, expected):
    decision = SimpleNamespace(recommendation=verdict, matches=(SimpleNamespace(reason=reason),))
    assert firewall_decision(name, decision, enabled=enabled, enrolled=enrolled).reason == expected


def test_original_scoring_and_time_boundaries():
    calculated = calculate('wallet', 'wallet_suspected_drain_pattern', Decimal('0.90'))
    score = calculated | {'revision_id': REVISION, 'evidence': {'digest': 'fixture'}}
    assert score['threat_level'] == 'High'
    assert incident_decision(action('move_funds'), 'drain_pattern', REVISION, score, 10, 11).status == 'advisory'
    assert incident_decision(action('move_funds'), 'drain_pattern', REVISION, score, 11, 11).reason == 'EVIDENCE_STALE'
    assert incident_decision(action('broader_block'), 'drain_pattern', REVISION, score, 99, 1010).reason == (
        'ACTION_WINDOW_INVALID')
    assert incident_decision(action('broader_block'), 'drain_pattern', REVISION, score, 1000, 1010).reason == (
        'ACTION_WINDOW_INVALID')


@pytest.mark.parametrize(('name','changes'), [
    ('broader_block', {'duration_seconds': 901}),
    ('broader_block', {'targets': [TARGET, TARGET]}),
    ('alert', {'targets': []}),
    ('move_funds', {'account': ACCOUNT}),
    ('key_rotation', {'stop_at': 2}),
    ('revoke_approval', {'revocation': 'generic_call'}),
    ('revoke_approval', {'revocation': 'erc721_clear_token', 'token_id': str(2**256)}),
    ('revoke_approval', {'revocation': 'erc721_clear_token', 'token_id': '-1'}),
])
def test_action_validation(name, changes):
    with pytest.raises(ValueError):
        action(name, **changes)


def test_typed_revocation_variants():
    nft = action('revoke_approval', revocation='erc721_clear_token', token_id=str(2**256 - 1))
    assert nft.payload()['token_id'] == str(2**256 - 1)
    assert action('revoke_approval', revocation='nft_disable_operator').payload()['account'] == ACCOUNT
