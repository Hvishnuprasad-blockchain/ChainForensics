"""Authenticated dashboard and Telegram delivery for the local approval workflow."""

import asyncio
import re
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace

from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response

from cf_v2.alerts import DeliveryFailure
from cf_v2.canonical import canonical_bytes, parse_json
from cf_v2.flags import MonitorMode
from cf_v2.gateway.auth import IDENTIFIER as SUBJECT, decode
from cf_v2.gateway.dashboard import POLICY
from cf_v2.gateway.policy import Route
from cf_v2.hash_provider import HashProvider
from cf_v2.tx_firewall.approval import ApprovalError, ApprovalSigner, ApprovalWorkflow, Enrollment, FirewallEnrollment
from cf_v2.tx_firewall.decoder import fixed_hex
from cf_v2.tx_firewall.journal import DecisionJournal, JournalUnavailable

ASSESS = Route('/v2/policy/evaluate/{enrollment}', ('POST',), 'operate', deadline=3)
FIREWALL = Route('/v2/policy/firewall/{enrollment}/{decision}', ('POST',), 'operate', deadline=3)
DECISION = Route('/v2/policy/decisions/{decision}', permission='read', deadline=3)
DETAIL = Route('/v2/policy/approvals/{proposal}', permission='read', deadline=3)
ISSUE = Route('/v2/policy/approvals/{proposal}/issue', ('POST',), 'operate', deadline=3)
CONFIRM = Route('/v2/policy/approvals/{proposal}/confirm', ('POST',), 'operate', deadline=3)
DELIVER = Route('/v2/policy/approvals/{proposal}/telegram', ('POST',), 'operate', deadline=15)
PAGE = Route('/dashboard/policy/')
SCRIPT = Route('/_gateway/policy.js')
ROUTES = (ASSESS, FIREWALL, DECISION, DETAIL, ISSUE, CONFIRM, DELIVER, PAGE, SCRIPT)
IDENTITY = re.compile(r'[a-f0-9]{64}|[a-f0-9]{128}')
DECISION_ID = re.compile(r'[a-f0-9]{32}(?:\.[0-9]{1,2})?')
MAX_BODY = 12 * 1024
HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Policy approvals</title><link rel="stylesheet" href="/dashboard/styles.css">
<script defer src="/_gateway/policy.js"></script></head>
<body><main><h1>Policy approvals</h1>
<a href="/dashboard/">Dashboard</a>
<form id="policy-sign-in"><label for="policy-access">Gateway access token</label>
<input id="policy-access" type="password" autocomplete="off" required><button>Sign in</button></form>
<form id="policy-lookup"><label for="proposal-id">Proposal ID</label>
<input id="proposal-id" maxlength="128" required><button>Open proposal</button></form>
<section id="policy-review" hidden><h2>Review action</h2><pre id="policy-details"></pre>
<button type="button" id="policy-confirm">Confirm approval</button></section>
<p id="policy-status" role="status"></p></main></body></html>"""


class TelegramDelivery:
    def __init__(self, sender, chats, origin):
        if not chats or not set(chats) <= set(sender.chats):
            raise ValueError('Invalid approval chat enrollment')
        self.sender = sender
        self.chats = tuple(dict.fromkeys(chats))
        self.origin = origin

    async def send(self, proposal):
        action = proposal['action']['name']
        identity = proposal['proposal_id']
        # This link identifies a proposal. It carries no approval token or session credential.
        text = f'Policy approval requested for {action}. Review and confirm in ChainForensics.'
        markup = {'inline_keyboard': [[{'text': 'Review in dashboard',
                                        'url': f'{self.origin}/dashboard/policy/?proposal={identity}'}]]}
        for chat in self.chats:
            await self.sender.api('sendMessage', {'chat_id': chat, 'text': text, 'reply_markup': markup})


class ThreatEvidence:
    """Read the exact confidence from the enrolled V8 revision's canonical payload."""

    def __init__(self, projection):
        self.projection = projection

    @property
    def healthy(self):
        return self.projection.healthy

    def get(self, incident):
        path = self.projection.path.as_uri() + '?mode=ro'
        with closing(sqlite3.connect(path, uri=True, timeout=0.1)) as db:
            return self._latest(db, incident)

    @contextmanager
    def fenced(self, incident):
        if not self.healthy:
            yield None
            return
        path = self.projection.path.as_uri() + '?mode=rw'
        with closing(sqlite3.connect(path, uri=True, timeout=0)) as db:
            # Reserve against the V8 writer without waiting or changing projection data.
            db.execute('BEGIN IMMEDIATE')
            yield self._latest(db, incident) if self.healthy else None

    @staticmethod
    def _latest(db, incident):
        row = db.execute('SELECT revision,payload FROM v8_threat_revision WHERE incident=? '
                         'ORDER BY position DESC LIMIT 1', (incident,)).fetchone()
        if row is None:
            return None
        return parse_json(row[1]) | {'revision_id': row[0]}


class PolicyAPI:
    def __init__(self, workflow, origin, telegram=None):
        self.workflow = workflow
        self.origin = origin
        self.telegram = telegram

    async def dispatch(self, request, route, params, identity, body):
        if route is PAGE:
            return HTMLResponse(HTML, headers={'Content-Security-Policy': POLICY})
        if route is SCRIPT:
            return FileResponse(Path(__file__).parents[1] / 'gateway' / 'policy_dashboard.js',
                                media_type='text/javascript')
        actor = identity.subject
        try:
            if request.scope['query_string'] or len(body) > MAX_BODY:
                raise ApprovalError('POLICY_REQUEST_INVALID', 422)
            if request.method == 'POST':
                origin = request.headers.get('origin')
                if origin not in (None, self.origin):
                    raise ApprovalError('POLICY_ORIGIN_DENIED', 403)
            if route in (ASSESS, FIREWALL, DECISION):
                result = await self._assessment_route(route, params, actor, body)
            else:
                proposal = params['proposal']
                if not IDENTITY.fullmatch(proposal):
                    raise ApprovalError('POLICY_REQUEST_INVALID', 422)
                result = await self._proposal_route(request, route, proposal, actor, body)
            return Response(canonical_bytes(result), media_type='application/json')
        except ApprovalError as fault:
            return JSONResponse({'reason': fault.reason}, status_code=fault.status)
        except (sqlite3.Error, OSError, JournalUnavailable):
            return JSONResponse({'reason': 'MONITOR_EVIDENCE_GAP'}, status_code=503)

    async def _assessment_route(self, route, params, actor, body):
        if body or ('enrollment' in params and not SUBJECT.fullmatch(params['enrollment'])) or (
                'decision' in params and not DECISION_ID.fullmatch(params['decision'])):
            raise ApprovalError('POLICY_REQUEST_INVALID', 422)
        if route is DECISION:
            return await asyncio.to_thread(self.workflow.decision, params['decision'], actor)
        if route is FIREWALL:
            return await asyncio.to_thread(self.workflow.assess_firewall, params['enrollment'], params['decision'], actor)
        return await asyncio.to_thread(self.workflow.assess, params['enrollment'], actor)

    async def _proposal_route(self, request, route, proposal, actor, body):
        if route is DETAIL:
            if body:
                raise ApprovalError('POLICY_REQUEST_INVALID', 422)
            return await asyncio.to_thread(self.workflow.view, proposal, actor)
        if route is DELIVER:
            if body:
                raise ApprovalError('POLICY_REQUEST_INVALID', 422)
            return await self._deliver(proposal, actor)
        fields = {'display_digest'} if route is ISSUE else {'display_digest', 'token', 'confirmed'}
        if (request.headers.get('content-type', '').split(';', 1)[0].lower() != 'application/json'
                or request.headers.get('content-encoding', 'identity') != 'identity'):
            raise ApprovalError('POLICY_REQUEST_INVALID', 415)
        try:
            data = parse_json(body)
            if (type(data) is not dict or data.keys() != fields or type(data['display_digest']) is not str
                    or len(data['display_digest']) > 150):
                raise ValueError('Invalid fields')
            if route is CONFIRM and (data['confirmed'] is not True or type(data['token']) is not str
                                     or len(data['token']) > 8192):
                raise ValueError('Missing deliberate confirmation')
        except ValueError:
            raise ApprovalError('POLICY_REQUEST_INVALID', 422) from None
        if route is ISSUE:
            return await asyncio.to_thread(self.workflow.issue, proposal, actor, data['display_digest'])
        return await asyncio.to_thread(self.workflow.confirm, proposal, actor, data['display_digest'], data['token'])

    async def _deliver(self, proposal, actor):
        if self.telegram is None:
            raise ApprovalError('TELEGRAM_UNAVAILABLE', 503)
        payload = await asyncio.to_thread(self.workflow.view, proposal, actor, operator=True)
        if payload['consumed'] or int(self.workflow.clock()) >= payload['expires']:
            raise ApprovalError('PROPOSAL_INACTIVE')
        await asyncio.to_thread(self.workflow.delivery, proposal, actor, 'attempted')
        try:
            async with asyncio.timeout(10):
                await self.telegram.send(payload)
        except (DeliveryFailure, TimeoutError):
            await asyncio.to_thread(self.workflow.delivery, proposal, actor, 'unavailable')
            raise ApprovalError('TELEGRAM_UNAVAILABLE', 503) from None
        await asyncio.to_thread(self.workflow.delivery, proposal, actor, 'delivered')
        return {'status': 'delivered'}


def configured_api(flags, env, settings, threat, telegram):
    path = env.get('CF_V9_POLICY_CONFIG')
    if flags.tx_firewall != MonitorMode.MONITOR or not path:
        return None
    if threat is None:
        raise ValueError('Policy workflow requires the V8 threat projection')
    with Path(path).open('rb') as handle:
        raw = handle.read(262145)
    if len(raw) > 262144:
        raise ValueError('V9 policy enrollment exceeds its limit')
    data = parse_json(raw)
    fields = {'journal', 'deployment', 'chain_id', 'genesis', 'principal', 'policy_version', 'generation',
              'issuer', 'operators', 'enrollments', 'telegram_chats'}
    if type(data) is not dict or not fields <= data.keys() or data.keys() - fields - {'firewall'}:
        raise ValueError('Invalid V9 policy enrollment fields')
    if (not Path(data['journal']).is_absolute() or not SUBJECT.fullmatch(data['deployment'])
            or not SUBJECT.fullmatch(data['principal']) or type(data['chain_id']) is not int
            or not 0 < data['chain_id'] < 2**53
            or type(data['operators']) is not list or type(data['enrollments']) is not dict
            or len(data['enrollments']) > 256 or type(data['telegram_chats']) is not list):
        raise ValueError('Invalid V9 policy enrollment')
    local = SimpleNamespace(deployment=data['deployment'], chain_id=data['chain_id'],
                            genesis=fixed_hex(data['genesis'], 32))
    journal = DecisionJournal(data['journal'], local, data['principal'], HashProvider.from_flags(flags))
    if journal.path == threat.path.resolve() or (
            journal.path.exists() and threat.path.exists() and journal.path.samefile(threat.path)):
        raise ValueError('The policy journal and V8 projection require distinct SQLite files')
    enrollments = {}
    for key, entry in data['enrollments'].items():
        if not SUBJECT.fullmatch(key):
            raise ValueError('Invalid V9 action enrollment identifier')
        enrollments[key] = Enrollment.load(entry)
    firewall = data.get('firewall', {})
    if type(firewall) is not dict or len(firewall) > 256 or any(not SUBJECT.fullmatch(key) for key in firewall):
        raise ValueError('Invalid V9 firewall enrollments')
    firewall = {key: FirewallEnrollment.load(entry) for key, entry in firewall.items()}
    signer = ApprovalSigner.from_seed(data['issuer'], decode(env.get('CF_V9_APPROVAL_SEED', '')))
    workflow = ApprovalWorkflow(journal, ThreatEvidence(threat), signer, policy_version=data['policy_version'],
                                generation=data['generation'], enrollments=enrollments, operators=data['operators'],
                                firewall=firewall)
    workflow.initialize()
    if data['telegram_chats'] and telegram is None:
        raise ValueError('Approval chats require the enrolled Telegram channel')
    delivery = TelegramDelivery(telegram, data['telegram_chats'], settings.public_origin) if data['telegram_chats'] else None
    return PolicyAPI(workflow, settings.public_origin, delivery)
