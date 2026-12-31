import asyncio
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from secrets import token_bytes
from threading import Barrier
from time import time
from types import SimpleNamespace

import httpx
import pytest

from cf_v2.flags import load_flags
from cf_v2.gateway.app import Gateway, Settings
from cf_v2.gateway.auth import COOKIE, Credentials, SigningKey, encode
from cf_v2.canonical import canonical_bytes
from cf_v2.tx_firewall.api import PolicyAPI, TelegramDelivery, ThreatEvidence, configured_api
from cf_v2.tx_firewall.approval import ApprovalError, ApprovalSigner, ApprovalWorkflow, Enrollment, FirewallEnrollment
from cf_v2.tx_firewall.journal import DecisionJournal, JournalUnavailable
from cf_v2.tx_firewall.launch import main as proxy_main
from tests_v2.test_v9_policy import REVISION, action, evidence
from tests_v2.test_v9_rules import NATIVE, TX, policy_config
from cf_v2.tx_firewall.rules import RulePolicy

OPERATOR = 'operator'
APPROVER = 'approver'
ORIGIN = 'https://gateway.test'


class Projection:
    healthy = True

    def __init__(self):
        self.record = evidence('drain_pattern', 'High', '0.90')

    def get(self, incident):
        assert incident == 'incident-1'
        return self.record

    @contextmanager
    def fenced(self, incident):
        yield self.get(incident) if self.healthy else None


@pytest.fixture
def system(tmp_path):
    now = [2_000_000_000]
    local = SimpleNamespace(deployment='sandbox', chain_id=31337, genesis='0x' + '12' * 32)
    journal = DecisionJournal(tmp_path / 'decisions.db', local, 'local-client')
    signer = ApprovalSigner.from_seed('fixture-issuer', token_bytes(32))
    projection = Projection()
    enrollments = {
        'revoke': Enrollment('incident-1', REVISION, now[0] + 900, 'drain_pattern',
                             action('revoke_approval'), APPROVER),
        'block': Enrollment('incident-1', REVISION, now[0] + 900, 'drain_pattern',
                            action('broader_block', stop_at=now[0] + 900), APPROVER),
        'funds': Enrollment('incident-1', REVISION, now[0] + 900, 'drain_pattern', action('move_funds'), None),
        'pause': Enrollment('incident-1', REVISION, now[0] + 900, 'drain_pattern', action('guardian_pause'), None),
    }
    workflow = ApprovalWorkflow(journal, projection, signer, policy_version='sandbox-1', generation=1,
                                enrollments=enrollments, operators=[OPERATOR], clock=lambda: now[0],
                                firewall={'block': FirewallEnrollment('block_transaction', TX.sender, TX.target)})
    workflow.initialize()
    return SimpleNamespace(workflow=workflow, now=now, projection=projection, local=local, journal=journal,
                           signer=signer, enrollments=enrollments)


def proposal(workflow, key='revoke'):
    identity = workflow.assess(key, OPERATOR)['proposal_id']
    return identity, workflow.view(identity, APPROVER)['display_digest']


def records(system):
    with closing(sqlite3.connect(system.journal.path)) as db:
        return [json.loads(row[0]) for row in db.execute('SELECT payload FROM v9_decisions ORDER BY position')]


def test_signed_workflow_explicit_binding_and_audit(system):
    flow = system.workflow
    identity, display = proposal(flow)
    assert proposal(flow) == (identity, display)
    with pytest.raises(ApprovalError, match='APPROVER_UNAUTHORIZED'):
        flow.issue(identity, OPERATOR, display)
    with pytest.raises(ApprovalError, match='DISPLAY_MISMATCH'):
        flow.issue(identity, APPROVER, 'wrong')
    issued = flow.issue(identity, APPROVER, display)
    token = issued['token']
    claims = system.signer.verify(token)
    assert issued['expires'] - system.now[0] == 300
    assert claims['action'] == action('revoke_approval').payload()
    assert claims['scope'] == flow.scope and claims['sub'] == APPROVER and claims['incident'] == 'incident-1'
    outcome = flow.confirm(identity, APPROVER, display, token)
    assert outcome['status'] == 'consumed' and outcome['execution'] == 'disabled'
    with pytest.raises(ApprovalError, match='APPROVAL_ALREADY_CONSUMED'):
        flow.confirm(identity, APPROVER, display, token)
    stored = records(system)
    assert [row['action'] for row in stored[-5:]] == [
        'approval_rejected', 'approval_token_issued', 'approval_confirmed', 'approval_consumed', 'approval_rejected']
    assert all(row['enforcement_outcome'] == 'observed_only' and row['anchor_status'] == 'unanchored' for row in stored)
    assert token not in json.dumps(stored)
    assert system.journal.verify()[0] == len(stored)


@pytest.mark.parametrize('claim_path', [
    ('action','name'), ('action','targets'), ('action','account'), ('scope','deployment'), ('scope','genesis'),
    ('scope','chain_id'), ('policy_version',), ('sub',), ('aud',), ('iss',), ('incident',), ('revision',),
])
def test_exact_claim_mismatches_are_rejected_even_if_signed(system, claim_path):
    flow = system.workflow
    identity, display = proposal(flow)
    token = flow.issue(identity, APPROVER, display)['token']
    altered = system.signer.verify(token)
    owner = altered if len(claim_path) == 1 else altered[claim_path[0]]
    owner[claim_path[-1]] = 'mismatched'
    with pytest.raises(ApprovalError, match='TOKEN_BINDING_MISMATCH'):
        flow.confirm(identity, APPROVER, display, system.signer.sign(altered))


def test_wrong_token_proposal_invalid_signature_and_unissued_id(system):
    flow = system.workflow
    identity, display = proposal(flow)
    other_id, other_display = proposal(flow, 'block')
    token = flow.issue(identity, APPROVER, display)['token']
    with pytest.raises(ApprovalError, match='TOKEN_BINDING_MISMATCH'):
        flow.confirm(other_id, APPROVER, other_display, token)
    claims = system.signer.verify(token)
    wrong_signer = ApprovalSigner.from_seed('fixture-issuer', token_bytes(32))
    with pytest.raises(ApprovalError, match='TOKEN_INVALID'):
        flow.confirm(identity, APPROVER, display, wrong_signer.sign(claims))
    claims['jti'] = 'a' * 32
    with pytest.raises(ApprovalError, match='TOKEN_NOT_ISSUED'):
        flow.confirm(identity, APPROVER, display, system.signer.sign(claims))


def test_expiry_and_evidence_revision_changes(system):
    flow = system.workflow
    identity, display = proposal(flow)
    token = flow.issue(identity, APPROVER, display)['token']
    system.now[0] += 300
    with pytest.raises(ApprovalError, match='TOKEN_EXPIRED'):
        flow.confirm(identity, APPROVER, display, token)
    system.projection.record = system.projection.record | {'revision_id': 'newer'}
    with pytest.raises(ApprovalError, match='EVIDENCE_STALE'):
        flow.issue(identity, APPROVER, display)
    assert flow.assess('revoke', OPERATOR)['reason'] == 'EVIDENCE_STALE'
    system.projection.healthy = False
    assert flow.assess('revoke', OPERATOR)['reason'] == 'EVIDENCE_MISSING'


def test_version_change_fences_previous_process_and_cannot_resurrect_token(system):
    flow = system.workflow
    identity, display = proposal(flow)
    token = flow.issue(identity, APPROVER, display)['token']
    current = ApprovalWorkflow(system.journal, system.projection, system.signer, policy_version='sandbox-2',
                               generation=2, enrollments=system.enrollments, operators=[OPERATOR],
                               clock=lambda: system.now[0])
    current.initialize()
    current.initialize()
    with pytest.raises(ApprovalError, match='POLICY_VERSION_STALE'):
        flow.initialize()
    with pytest.raises(ApprovalError, match='POLICY_VERSION_STALE'):
        flow.confirm(identity, APPROVER, display, token)
    with pytest.raises(ApprovalError, match='POLICY_VERSION_STALE'):
        current.confirm(identity, APPROVER, display, token)
    new_identity, new_display = proposal(current)
    with pytest.raises(ApprovalError, match='TOKEN_BINDING_MISMATCH'):
        current.confirm(new_identity, APPROVER, new_display, token)


def test_sixteen_parallel_redemptions_and_restart(system):
    flow = system.workflow
    identity, display = proposal(flow)
    tokens = [flow.issue(identity, APPROVER, display)['token'] for _ in range(2)]
    barrier = Barrier(16, timeout=5)

    def redeem(index):
        barrier.wait()
        try:
            return flow.confirm(identity, APPROVER, display, tokens[index % 2])['status']
        except ApprovalError as error:
            return error.reason
        except (JournalUnavailable, sqlite3.OperationalError):
            return 'MONITOR_EVIDENCE_GAP'

    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(pool.map(redeem, range(16)))
    consumed = outcomes.count('consumed')
    replayed = outcomes.count('APPROVAL_ALREADY_CONSUMED')
    gaps = outcomes.count('MONITOR_EVIDENCE_GAP')
    print(f'16-way approval fixture: {consumed} consumed, {replayed} replay rejections, {gaps} admission gaps')
    assert consumed == 1 and replayed + gaps == 15
    for index in range(gaps):
        with pytest.raises(ApprovalError, match='APPROVAL_ALREADY_CONSUMED'):
            flow.confirm(identity, APPROVER, display, tokens[index % 2])
    flow.initialize()
    assert flow.view(identity, APPROVER)['consumed'] is True
    stored = records(system)
    assert sum(row['action'] == 'approval_consumed' for row in stored) == 1
    assert sum(row['action'] == 'approval_rejected' for row in stored) == 15


def test_firewall_evidence_and_advisory_action_stays_local(system):
    flow = system.workflow
    assert flow.assess('funds', OPERATOR)['status'] == 'advisory'
    assert flow.assess('pause', OPERATOR)['status'] == 'abstain'
    decision_id = '1' * 32
    rules = RulePolicy.load(policy_config(deny={'target': [TX.target]}))
    system.journal.append({'correlation': decision_id}, rules, TX, NATIVE)
    result = flow.assess_firewall('block', decision_id, OPERATOR)
    assert result['status'] == 'recommended' and result['execution'] == 'disabled'
    assert flow.decision(decision_id, OPERATOR)['recommendation'] == 'block'
    assert flow.assess_firewall('block', result['decision_id'], OPERATOR)['reason'] == 'ACTION_SCOPE_UNAUTHORIZED'


class FakeTelegram:
    chats = ('-123', '-456')

    def __init__(self):
        self.messages = []

    async def api(self, method, data):
        self.messages.append((method, data))


class GatewayEvidence:
    healthy = True

    def report(self, *fields):
        pass


def test_dashboard_and_telegram_require_independent_gateway_approval(system):
    async def run():
        now = int(time())
        credentials = Credentials('fixture', 'gateway', SigningKey('key', token_bytes(64), now - 10, now + 600))
        settings = Settings('monitor', 'http://127.0.0.1:8001', ORIGIN, frozenset({'https://other.test'}), credentials)
        sender = FakeTelegram()
        delivery = TelegramDelivery(sender, ['-123'], ORIGIN)
        api = PolicyAPI(system.workflow, ORIGIN, delivery)
        gateway = Gateway(settings, GatewayEvidence(), policy_api=api)
        bare = Gateway(settings, GatewayEvidence())
        operator = {'Authorization': 'Bearer ' + credentials.issue(OPERATOR, ('read', 'operate'))}
        approver = credentials.issue(APPROVER, ('read', 'operate'))
        reader = {'Authorization': 'Bearer ' + credentials.issue(APPROVER, ('read',))}
        transport = httpx.ASGITransport(app=gateway.app)
        async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client:
            assert (await client.get('/_gateway/healthz')).json() == {'status': 'ok'}
            assert (await client.get('/dashboard/')).text.find('/dashboard/policy/') >= 0
            assert 'Confirm approval' in (await client.get('/dashboard/policy/')).text
            assert 'confirmed: true' in (await client.get('/_gateway/policy.js')).text
            assessed = await client.post('/v2/policy/evaluate/revoke', headers=operator)
            identity = assessed.json()['proposal_id']
            path = f'/v2/policy/approvals/{identity}'
            assert (await client.get(path)).status_code == 401
            assert (await client.get(path, headers=operator)).status_code == 403
            assert (await client.post(path + '/telegram', headers=operator)).json() == {'status': 'delivered'}
            method, message = sender.messages[0]
            assert method == 'sendMessage' and message['chat_id'] == '-123'
            button = message['reply_markup']['inline_keyboard'][0][0]
            assert set(button) == {'text', 'url'} and button['url'].endswith(f'?proposal={identity}')
            assert approver not in str(message) and len(sender.messages) == 1
            assert (await client.post(path + '/confirm', json=message)).status_code == 401
            display = (await client.get(path, headers=reader)).json()['display_digest']
            assert (await client.post(path + '/issue', headers=reader, json={'display_digest': display})).status_code == 403
            session = await client.post('/_gateway/session', headers={'Origin': ORIGIN, 'Authorization': 'Bearer ' + approver})
            assert session.status_code == 204 and COOKIE in client.cookies
            browser = {'Origin': ORIGIN, 'Sec-Fetch-Site': 'same-origin'}
            bad_origin = browser | {'Origin': 'https://other.test'}
            assert (await client.post(path + '/issue', headers=bad_origin, json={'display_digest': display})).status_code == 403
            issued = await client.post(path + '/issue', headers=browser, json={'display_digest': display})
            assert issued.status_code == 200 and issued.headers['Cache-Control'] == 'no-store'
            payload = {'display_digest': display, 'token': issued.json()['token'], 'confirmed': False}
            assert (await client.post(path + '/confirm', headers=browser, json=payload)).status_code == 422
            done = await client.post(path + '/confirm', headers=browser, json=payload | {'confirmed': True})
            assert done.status_code == 200 and done.json()['execution'] == 'disabled'
            assert issued.json()['token'] not in json.dumps(records(system))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=bare.app), base_url=ORIGIN) as client:
            assert (await client.get('/_gateway/healthz')).json() == {'status': 'ok'}
            assert (await client.get('/dashboard/policy/')).status_code == 404
            assert '/dashboard/policy/' not in (await client.get('/dashboard/')).text
    asyncio.run(run())


def test_launcher_explicit_enrollment_and_default_off(tmp_path, system):
    settings = SimpleNamespace(public_origin=ORIGIN)
    path = tmp_path / 'config.json'
    entry = system.enrollments['revoke']
    config = {'journal': str(system.journal.path), 'deployment': system.local.deployment,
              'chain_id': system.local.chain_id, 'genesis': system.local.genesis, 'principal': 'local-client',
              'policy_version': 'sandbox-2', 'generation': 2, 'issuer': 'fixture-issuer', 'operators': [OPERATOR],
              'enrollments': {'revoke': {'action': entry.action.payload(), 'incident': entry.incident,
                                         'revision': entry.revision, 'family': entry.family,
                                         'expires': entry.expires, 'approver': entry.approver}}, 'telegram_chats': []}
    path.write_text(json.dumps(config), encoding='utf-8')
    env = {'CF_V9_POLICY_CONFIG': str(path), 'CF_V9_APPROVAL_SEED': encode(token_bytes(32))}
    assert configured_api(load_flags({}), env, settings, None, None) is None
    flags = load_flags({'V2_TX_FIREWALL': 'monitor'})
    system.projection.path = tmp_path / 'projection.sqlite3'
    api = configured_api(flags, env, settings, system.projection, None)
    assert api.workflow.policy_version == 'sandbox-2' and api.telegram is None
    assert not api.workflow.guardian_enrolled
    system.projection.path = system.journal.path
    with pytest.raises(ValueError, match='distinct SQLite files'):
        configured_api(flags, env, settings, system.projection, None)
    with pytest.raises(SystemExit, match='2'):
        proxy_main([], {'V2_TX_FIREWALL': 'enforce', 'V2_GUARDIAN': 'on'})


def test_projection_uses_exact_confidence(tmp_path):
    path = tmp_path / 'threat.sqlite3'
    with closing(sqlite3.connect(path)) as db, db:
        db.execute('CREATE TABLE v8_threat_revision (incident TEXT, position INTEGER, revision TEXT, payload BLOB)')
        for revision, confidence in [(1, '0.9'), (2, '0.899999999999999999999999999999')]:
            row = evidence('drain_pattern', 'High', confidence)
            db.execute('INSERT INTO v8_threat_revision VALUES (?,?,?,?)',
                       ('incident-1', revision, str(revision), canonical_bytes(row)))
    reader = ThreatEvidence(SimpleNamespace(path=path, healthy=True))
    assert reader.healthy and reader.get('unknown') is None
    observed = reader.get('incident-1')
    assert observed['revision_id'] == '2'
    assert observed['detection_confidence'] < evidence('drain_pattern', 'High', '0.9')['detection_confidence']


def test_external_writer_contention_exposes_gap_without_consuming_approval(system):
    flow = system.workflow
    identity, display = proposal(flow)
    token = flow.issue(identity, APPROVER, display)['token']
    before = records(system)
    with closing(sqlite3.connect(system.journal.path)) as writer:
        writer.execute('BEGIN IMMEDIATE')
        with pytest.raises(sqlite3.OperationalError, match='locked'):
            flow.confirm(identity, APPROVER, display, token)
        assert not flow.view(identity, APPROVER)['consumed']
        assert records(system) == before
    assert flow.confirm(identity, APPROVER, display, token)['status'] == 'consumed'


@pytest.fixture
def live_revision(system, tmp_path):
    path = tmp_path / 'projection.sqlite3'
    projection = ThreatEvidence(SimpleNamespace(path=path, healthy=True))
    with closing(sqlite3.connect(path)) as db, db:
        db.execute('CREATE TABLE v8_threat_revision (incident TEXT, position INTEGER, revision TEXT, payload BLOB)')

    def publish(revision, position):
        with closing(sqlite3.connect(path, timeout=0)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO v8_threat_revision VALUES (?,?,?,?)',
                       ('incident-1', position, revision, canonical_bytes(system.projection.record)))

    publish(REVISION, 1)
    system.workflow.projection = projection
    return path, publish


def test_revision_change_during_admission_prevents_consumption(system, live_revision, monkeypatch):
    _, publish = live_revision
    flow = system.workflow
    identity, display = proposal(flow)
    token = flow.issue(identity, APPROVER, display)['token']
    original_write = system.journal._write

    @contextmanager
    def publish_before_admission():
        publish('revised-during-admission', 2)
        with original_write() as db:
            yield db

    with monkeypatch.context() as patch:
        patch.setattr(system.journal, '_write', publish_before_admission)
        with pytest.raises(ApprovalError, match='EVIDENCE_STALE'):
            flow.confirm(identity, APPROVER, display, token)
    assert not flow.view(identity, APPROVER)['consumed']
    audit = records(system)
    assert audit[-1]['reason'] == 'EVIDENCE_STALE'
    assert {row['action'] for row in audit}.isdisjoint({'approval_confirmed', 'approval_consumed'})


def test_projection_reservation_spans_commit_and_valid_approval_is_single_use(system, live_revision, monkeypatch):
    _, publish = live_revision
    flow = system.workflow
    identity, display = proposal(flow)
    token = flow.issue(identity, APPROVER, display)['token']
    original_write = system.journal._write

    @contextmanager
    def verify_reservation_through_commit():
        with original_write() as db:
            yield db
        assert flow.view(identity, APPROVER)['consumed']
        with pytest.raises(sqlite3.OperationalError, match='locked'):
            publish('concurrent-revision', 2)

    with monkeypatch.context() as patch:
        patch.setattr(system.journal, '_write', verify_reservation_through_commit)
        assert flow.confirm(identity, APPROVER, display, token)['status'] == 'consumed'
    with pytest.raises(ApprovalError, match='APPROVAL_ALREADY_CONSUMED'):
        flow.confirm(identity, APPROVER, display, token)
    publish('revision-after-commit', 2)
    assert flow.projection.get('incident-1')['revision_id'] == 'revision-after-commit'


def test_busy_projection_leaves_no_approval_state_change(system, live_revision):
    path, _ = live_revision
    flow = system.workflow
    identity, display = proposal(flow)
    token = flow.issue(identity, APPROVER, display)['token']
    before = records(system)
    with closing(sqlite3.connect(path)) as writer:
        writer.execute('BEGIN IMMEDIATE')
        with pytest.raises(sqlite3.OperationalError, match='locked'):
            flow.confirm(identity, APPROVER, display, token)
        assert not flow.view(identity, APPROVER)['consumed']
        assert records(system) == before
    assert flow.confirm(identity, APPROVER, display, token)['status'] == 'consumed'
