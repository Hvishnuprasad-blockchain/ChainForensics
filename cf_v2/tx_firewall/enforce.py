"""Owner-authorized transaction screening on a disposable loopback node."""

import asyncio
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from time import monotonic, time

from Crypto.Signature.eddsa import import_public_key

from cf_v2.canonical import canonical_bytes
from cf_v2.hash_provider import HashProvider, PayloadType
from cf_v2.tx_firewall.anchor import RPC_FAILURE, ChainConflict
from cf_v2.tx_firewall.approval import ApprovalError, ApprovalSigner
from cf_v2.tx_firewall.decoder import DecodeError, fixed_hex
from cf_v2.tx_firewall.journal import JournalUnavailable
from cf_v2.tx_firewall.proxy import REQUEST_TIMEOUT, MonitorProxy, UpstreamError, _error
from cf_v2.tx_firewall.rate_limit import Source
from cf_v2.tx_firewall.rules import evaluate

JOURNAL_ERRORS = (OSError, sqlite3.Error, JournalUnavailable)
STATE_ERRORS = (UpstreamError, ValueError, KeyError, TypeError)


def enrollment_digest(data):
    return HashProvider().digest(canonical_bytes(data), PayloadType.CHAIN_EVENT).hex


class OwnerGrant:
    """A deployment grant is distinct from a single-use incident approval."""

    def __init__(self, path, public_key, digest, *, scope='screen_submission', clock=time):
        self.path = Path(path)
        self.verifier = ApprovalSigner('owner', None, import_public_key(bytes.fromhex(public_key)))
        self.digest = digest
        self.scope = scope
        self.clock = clock

    def current(self):
        try:
            with self.path.open('rb') as source:
                token = source.read(8193).strip().decode('ascii')
            claims = self.verifier.verify(token)
            if (claims.keys() == {'aud', 'enrollment', 'scope', 'generation', 'expires'}
                    and claims['aud'] == 'chainforensics-v9-disposable-enforce'
                    and claims['enrollment'] == self.digest and claims['scope'] == self.scope
                    and type(claims['generation']) is int and 0 < claims['generation'] < 2**63
                    and type(claims['expires']) is int and claims['expires'] > self.clock()):
                return claims['generation']
        except (OSError, ValueError):
            pass
        return None


class EnforceProxy(MonitorProxy):
    enforce_available = True

    def __init__(self, *args, grant, anchor, **kwargs):
        super().__init__(*args, **kwargs)
        self.grant = grant
        self.anchor = anchor
        self.generation = None
        self.anchor_state = 'unverified'
        self._lease = None
        self._closing = False
        self._screening = asyncio.Lock()

    async def start(self):
        deadline = monotonic() + REQUEST_TIMEOUT
        client = await self.upstream.read('web3_clientVersion', [], deadline)
        if self.enrollment.chain_id != 31337 or not isinstance(client, str) or not client.startswith('HardhatNetwork/'):
            raise ValueError('Enforce requires the enrolled disposable Hardhat node')
        await super().start()
        if self.journal_ready:
            try:
                self._lease = sqlite3.connect(self.journal.path.with_suffix('.enforce-lock'), timeout=0)
                self._lease.execute('BEGIN IMMEDIATE')
                self.generation = await asyncio.to_thread(self._activate)
            except JOURNAL_ERRORS:
                if self._lease is not None:
                    self._lease.close()
                    self._lease = None
                self.journal_ready = False

    def _activate(self):
        self.journal.verify()
        generation = self.grant.current() if self.grant and self.policy else None
        if generation is not None:
            self.journal.activate_enforce(generation, self.grant.digest)
        return generation

    async def close(self):
        try:
            self._closing = True
            if self.worker is not None:
                await asyncio.gather(self.worker, return_exceptions=True)
            await super().close()
        finally:
            if self._lease is not None:
                self._lease.close()
                self._lease = None

    def _authorized(self):
        return self.generation is not None and self.grant.current() == self.generation

    async def _worker(self):
        while not self._closing:
            if self.anchor is not None and self.journal_ready and await asyncio.to_thread(self._authorized):
                if self.anchor_state == 'unverified':
                    try:
                        await asyncio.to_thread(self.anchor.transport.sample)
                        self.anchor_state = 'verified'
                    except ChainConflict as fault:
                        await asyncio.to_thread(self.anchor._hold, str(fault), None)
                        self.anchor_state = 'hold'
                        continue
                    except RPC_FAILURE:
                        await asyncio.sleep(0.1)
                        continue
                async with self._screening:
                    if await asyncio.to_thread(self._authorized):
                        self.anchor_state = await asyncio.to_thread(self.anchor.step)
            await asyncio.sleep(0.1)

    def _health(self):
        return super()._health() | {'mode': 'enforce', 'enforce_available': True,
                                    'policy_ready': self.policy is not None and self._authorized(),
                                    'anchor': self.anchor_state}

    def _anchor_held(self):
        if self.anchor is None or self.anchor_state in ('unverified', 'unavailable', 'hold'):
            return True
        return self.anchor.submission_held()

    async def release_backlog(self, expected_position, expected_digest):
        """Local operator release of a reconciled backlog using the pinned owner grant."""
        async with self.screening(monotonic() + REQUEST_TIMEOUT):
            if self.anchor is None or not await asyncio.to_thread(self._authorized):
                raise ApprovalError('OPERATION_AUTHORIZATION_UNAVAILABLE', 403)
            await asyncio.to_thread(self.anchor.release_backlog, expected_position, expected_digest)

    @staticmethod
    def _refusal(request, correlation, reason, *, blocked=False, evidence_gap=False):
        details = {'reason': reason, 'correlation': correlation}
        if evidence_gap:
            details['evidence_gap'] = 'JOURNAL_UNAVAILABLE'
        return _error(request.get('id'), -32090 if blocked else -32091,
                      'Transaction blocked' if blocked else 'Transaction held', **details)

    async def _enforce(self, request, correlation, deadline, response_limit, *, authorize_action=None):
        try:
            async with self.screening(deadline):
                return await self._screen(request, correlation, deadline, response_limit, authorize_action)
        except TimeoutError:
            return self._refusal(request, correlation, 'REQUEST_DEADLINE')

    @asynccontextmanager
    async def screening(self, deadline):
        async with asyncio.timeout(max(0, deadline - monotonic())):
            await self._screening.acquire()
        try:
            yield
        finally:
            self._screening.release()

    async def _screen(self, request, correlation, deadline, response_limit, authorize_action):
        refuse = self._refusal
        tx = call = allowance = simulation = source = None
        faults = []
        policy = self.policy if await asyncio.to_thread(self._authorized) else None
        observation = {'correlation': correlation, 'method': request['method'],
                       'authorization_generation': self.generation}
        try:
            tx = await self._submission(request)
            source = Source(self.enrollment.deployment, self.enrollment.chain_id, self.enrollment.genesis,
                            self.enrollment.principal, tx.sender)
            if policy is not None:
                call, allowance, simulation = await self._observe(tx, deadline)
                observation.update(block_hash=call.block_hash, registry_version=call.registry_version,
                                   standard=call.standard, operation=call.operation)
        except DecodeError as fault:
            faults.append(fault.reason)
        except STATE_ERRORS:
            faults.append('STATE_UNAVAILABLE')
        try:
            if not self.journal_ready:
                raise JournalUnavailable('Enforce journal is not ready')
            if await asyncio.to_thread(self._anchor_held):
                faults.append('ANCHOR_HOLD')
            decision = await asyncio.to_thread(self.journal.append, observation, policy, tx, call, source=source,
                                               allowance=allowance, simulation=simulation, faults=faults)
        except JOURNAL_ERRORS:
            self.metrics['gaps'] += 1
            assessment = evaluate(policy, tx, call, allowance=allowance, simulation=simulation, faults=faults)
            blocked = assessment.recommendation == 'block'
            reason = assessment.primary_reason if blocked else 'JOURNAL_UNAVAILABLE'
            return refuse(request, correlation, reason, blocked=blocked, evidence_gap=True)

        self.metrics['durable'] += 1
        if decision['enforcement_outcome'] == 'blocked':
            return refuse(request, correlation, decision['primary_reason'], blocked=True)
        if decision['enforcement_outcome'] == 'held':
            reason = faults[0] if faults else decision['faults'][0]
            if policy is None:
                reason = 'POLICY_UNAVAILABLE'
            return refuse(request, correlation, reason)
        return await self._dispatch_eligible(request, correlation, decision, deadline, response_limit, authorize_action)

    async def _dispatch_eligible(self, request, correlation, decision, deadline, response_limit, authorize_action):
        try:
            await asyncio.to_thread(self.journal.dispatch_event, decision, 'dispatch_intent', 'eligible')
            if authorize_action is not None:
                await asyncio.to_thread(authorize_action)
            head = await self.upstream.read('eth_getBlockByNumber', ['latest', False], deadline)
            if fixed_hex(head['hash'], 32) != decision['block_hash']:
                reason = 'STALE_STATE'
            elif await asyncio.to_thread(self._anchor_held):
                reason = 'ANCHOR_HOLD'
            elif not await asyncio.to_thread(self._authorized):
                reason = 'POLICY_UNAVAILABLE'
            elif monotonic() >= deadline:
                reason = 'REQUEST_DEADLINE'
            else:
                reason = None
        except JOURNAL_ERRORS:
            self.metrics['gaps'] += 1
            return self._refusal(request, correlation, 'JOURNAL_UNAVAILABLE', evidence_gap=True)
        except ApprovalError as fault:
            reason = fault.reason
        except ChainConflict:
            reason = 'STALE_STATE'
        except (STATE_ERRORS + RPC_FAILURE):
            reason = 'STATE_UNAVAILABLE'

        if reason is not None:
            reply = self._refusal(request, correlation, reason)
            outcome = 'held'
        else:
            try:
                reply = await self.upstream.exchange(request, deadline, response_limit)
                outcome = 'upstream_rejected' if reply is not None and 'error' in reply else 'forwarded'
            except UpstreamError:
                self.metrics['upstream_errors'] += 1
                reply = _error(request.get('id'), -32092, 'Upstream transport unavailable',
                               reason='SUBMISSION_UNKNOWN', correlation=correlation)
                outcome = 'submission_unknown'
        try:
            await asyncio.to_thread(self.journal.dispatch_event, decision, 'dispatch_result', outcome, reason=reason)
        except JOURNAL_ERRORS:
            self.metrics['gaps'] += 1
        return reply
