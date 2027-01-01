"""Local operator entry points for enrolled pause and revocation actions."""

import asyncio
from contextlib import closing
from time import monotonic

from eth_account import Account

from cf_v2.tx_firewall.anchor import RPC_FAILURE, ChainConflict
from cf_v2.tx_firewall.approval import ApprovalError
from cf_v2.tx_firewall.decoder import fixed_hex, quantity
from cf_v2.tx_firewall.enforce import EnforceProxy, enrollment_digest
from cf_v2.tx_firewall.proxy import MAX_RESPONSE, REQUEST_TIMEOUT, UpstreamError


def operations_digest(review, guardian, admin, guardian_abi):
    workflow = review.workflow
    return enrollment_digest({'policy': workflow.fingerprint, 'generation': workflow.generation,
                              'contracts': review.contracts, 'wallets': sorted(review.wallet_accounts),
                              'guardian': guardian, 'admin': admin, 'guardian_abi': guardian_abi})


class ControlledActions:
    """Execute an exact capability in the same disposable deployment as the firewall."""

    def __init__(self, app, review, grant, *, flags, guardian_key=None, admin=None, guardian_abi=None):
        self.review = review
        self.workflow = review.workflow
        self.app = app
        self.grant = grant
        self.flags = flags
        self.admin = admin
        self.guardian_abi = guardian_abi
        self._guardian = Account.from_key(guardian_key) if guardian_key is not None else None
        guardian = self._guardian.address if self._guardian else None
        endpoint = review.eth.w3.provider.endpoint_uri
        if (not isinstance(app, EnforceProxy) or not app.grant or self.workflow.journal is not app.journal
                or endpoint.rstrip('/') != str(app.upstream.endpoint).rstrip('/')
                or grant.scope != 'controlled_operations'
                or grant.verifier.public != app.grant.verifier.public
                or grant.digest != operations_digest(review, guardian, admin, guardian_abi)
                or (guardian and guardian.lower() in app.enrollment.senders)
                or (guardian and app.anchor and guardian.lower() == app.anchor.transport.signer.address.lower())):
            raise ValueError('Controlled action enrollment does not match the firewall')

    def _check(self, operator):
        self.workflow.check_operator(operator)
        guardian = self._guardian.address if self._guardian else None
        if (not self.app.journal_ready or not self.app._authorized()
                or self.grant.digest != operations_digest(self.review, guardian, self.admin, self.guardian_abi)
                or self.grant.current() != self.workflow.generation):
            raise ApprovalError('OPERATION_AUTHORIZATION_UNAVAILABLE', 403)
        if self.app._anchor_held():
            raise ApprovalError('ANCHOR_HOLD')

    def _reserve(self, entry, action, operator, *, proposal=None, transaction=None):
        with self.workflow.journal._write() as db:
            return self._reserve_in(db, entry, action, operator, proposal=proposal, transaction=transaction)

    def _reserve_in(self, db, entry, action, operator, *, proposal=None, transaction=None):
        identity = enrollment_digest({'scope': self.workflow.scope, 'incident': entry.incident,
                                      'revision': entry.revision, 'action': entry.action.payload()})
        self.workflow._active(db)
        db.execute('CREATE TABLE IF NOT EXISTS v9_controlled_intents (id TEXT PRIMARY KEY, '
                   'intent TEXT NOT NULL UNIQUE)')
        if db.execute('SELECT 1 FROM v9_controlled_intents WHERE id=?', (identity,)).fetchone() is not None:
            raise ApprovalError('OPERATION_ALREADY_RESERVED')
        intent = self.workflow._audit(db, 'operational_dispatch_intent', operator,
                                      operation=action, operation_id=identity, proposal=proposal,
                                      transaction=transaction, action_details=entry.action.payload(),
                                      enforcement_outcome='eligible')
        db.execute('INSERT INTO v9_controlled_intents VALUES (?,?)', (identity, intent))
        return identity

    async def block(self, proposal, operator):
        """Activate the exact signed target set until its approved stop time."""
        deadline = monotonic() + REQUEST_TIMEOUT
        async with self.app.screening(deadline):
            return await asyncio.to_thread(self._block, proposal, operator, deadline)

    def _block(self, proposal, operator, deadline):
        self._check(operator)
        workflow = self.workflow
        journal = workflow.journal
        with closing(journal._connect()) as db:
            entry, token = workflow._consumed(db, proposal, 'broader_block', 'BLOCK_ACTION_MISMATCH')
        with workflow.projection.fenced(entry.incident) as evidence, journal._write() as db:
            now = workflow._revalidate_consumed(db, proposal, entry, token, evidence)
            if not self.app._authorized() or self.grant.current() != workflow.generation:
                raise ApprovalError('OPERATION_AUTHORIZATION_UNAVAILABLE', 403)
            stop_at = min(entry.action.stop_at, entry.expires)
            stamp = journal.clock()
            if (abs(stamp // 1_000_000_000 - now) > 1 or stop_at * 1_000_000_000 <= stamp
                    or monotonic() >= deadline):
                raise ApprovalError('ACTION_WINDOW_INVALID')
            identity = self._reserve_in(db, entry, 'broader_block', operator, proposal=proposal)
            event = workflow._audit(db, 'timed_block_activated', operator, operation_id=identity,
                                    targets=list(entry.action.targets), stop_ns=stop_at * 1_000_000_000,
                                    authorization_generation=self.app.generation, policy_generation=workflow.generation,
                                    policy_fingerprint=workflow.fingerprint, enforcement_outcome='blocked')
            db.executemany('INSERT INTO v9_timed_blocks VALUES (?,?,?,?)', (
                (target, event, stop_at * 1_000_000_000, self.app.generation) for target in entry.action.targets
            ))
        return {'operation_id': identity, 'status': 'active', 'stop_at': stop_at}

    def _finish(self, identity, operator, outcome, transaction=None, *, reason=None):
        with self.workflow.journal._write() as db:
            self.workflow.journal._check_scope(db)
            self.workflow._audit(db, 'operational_dispatch_result', operator,
                                 operation_id=identity, enforcement_outcome=outcome, transaction=transaction,
                                 reason=reason)
        return {'operation_id': identity, 'status': outcome, 'transaction': transaction, 'reason': reason}

    async def revoke(self, proposal, account, operator):
        """Dispatch only the exact revocation authorized by a consumed approval."""
        deadline = monotonic() + REQUEST_TIMEOUT
        try:
            async with self.app.screening(deadline):
                return await self._revoke(proposal, account, operator, deadline)
        except TimeoutError:
            raise ApprovalError('REQUEST_DEADLINE') from None

    async def _revoke(self, proposal, account, operator, deadline):
        def authorize():
            self._check(operator)
            return self.review.wallet_capability(proposal, account)

        def reserve():
            with closing(self.workflow.journal._connect()) as db:
                self.workflow._active(db)
                enrollment = self.workflow._proposal(db, proposal)['enrollment']
            return self._reserve(self.workflow.enrollments[enrollment], 'revoke_approval', operator, proposal=proposal)

        capability = await asyncio.to_thread(authorize)
        if capability.sender not in self.app.enrollment.managed:
            raise ApprovalError('WALLET_AUTHORITY_UNAVAILABLE', 403)
        identity = await asyncio.to_thread(reserve)
        request = {'jsonrpc': '2.0', 'id': identity, 'method': 'eth_sendTransaction', 'params': [{
            'from': capability.sender, 'to': capability.target, 'data': capability.data, 'value': '0x0',
        }]}

        def recheck():
            current = authorize()
            if (capability.sender, capability.target, capability.data) != (current.sender, current.target, current.data):
                raise ApprovalError('WALLET_ACTION_MISMATCH', 403)

        reply = await self.app._screen(request, identity, deadline, MAX_RESPONSE, recheck)
        if 'result' in reply:
            return await asyncio.to_thread(self._finish, identity, operator, 'submitted', reply['result'])
        error = reply['error']
        outcome = {-32090: 'blocked', -32091: 'held', -32092: 'submission_unknown'}.get(error['code'], 'rejected')
        reason = error.get('data', {}).get('reason') if isinstance(error.get('data'), dict) else None
        return await asyncio.to_thread(self._finish, identity, operator, outcome, reason=reason)

    async def pause(self, enrollment, operator):
        """Use the dedicated guardian account for the enrolled zero-value pause call."""
        if self._guardian is None or self.admin is None or self.guardian_abi is None:
            raise ApprovalError('GUARDIAN_DISABLED', 403)
        deadline = monotonic() + REQUEST_TIMEOUT
        try:
            async with self.app.screening(deadline):
                return await self._pause(enrollment, operator, deadline)
        except TimeoutError:
            raise ApprovalError('REQUEST_DEADLINE') from None

    async def _pause(self, enrollment, operator, deadline):
        def authorize():
            self._check(operator)
            return self.review.pause_fixture(enrollment, guardian=self._guardian.address, admin=self.admin,
                                             abi=self.guardian_abi, flags=self.flags, disposable=True)

        def prepare():
            capability = authorize()
            eth = self.review.eth
            signed = self._guardian.sign_transaction({
                'to': capability.target, 'data': capability.data, 'value': 0, 'chainId': 31337,
                'nonce': eth.get_transaction_count(capability.sender, 'pending'), 'gas': 100_000,
                'gasPrice': eth.gas_price,
            })
            return capability, signed

        capability, signed = await asyncio.to_thread(prepare)
        tx_hash = signed.hash.to_0x_hex()
        entry = self.workflow.enrollments[enrollment]
        identity = await asyncio.to_thread(self._reserve, entry, 'guardian_pause', operator, transaction=tx_hash)
        try:
            if await asyncio.to_thread(authorize) != capability or monotonic() >= deadline:
                return await asyncio.to_thread(self._finish, identity, operator, 'held')
            head = await self.app.upstream.read('eth_getBlockByNumber', ['latest', False], deadline)
            if fixed_hex(head['hash'], 32) != capability.block_hash:
                return await asyncio.to_thread(self._finish, identity, operator, 'held', reason='STALE_STATE')
            witness = {'hash': tx_hash, 'after_block': hex(quantity(head['number']))}
        except (ApprovalError, ChainConflict, UpstreamError, ValueError, KeyError, *RPC_FAILURE):
            return await asyncio.to_thread(self._finish, identity, operator, 'held')
        request = {'jsonrpc': '2.0', 'id': identity, 'method': 'eth_sendRawTransaction',
                   'params': [signed.raw_transaction.to_0x_hex()]}
        decision = {'schema': 1, 'scope': self.workflow.journal.scope, 'mode': 'enforce',
                    'policy_version': self.workflow.policy_version, 'actor': capability.sender.lower(),
                    'target': capability.target.lower(), 'method': request['method'], 'correlation': identity,
                    'authorization_generation': self.app.generation, 'block_hash': capability.block_hash}

        def recheck():
            if authorize() != capability:
                raise ChainConflict('ACTION_CHAIN_STATE_STALE')

        reply = await self.app._forward(request, decision, witness, deadline, MAX_RESPONSE, recheck)
        if 'result' in reply:
            return await asyncio.to_thread(self._finish, identity, operator, 'submitted', tx_hash)
        code = reply['error']['code']
        if code == -32092:
            return await asyncio.to_thread(self._finish, identity, operator, 'submission_unknown', tx_hash)
        return await asyncio.to_thread(self._finish, identity, operator, 'held' if code == -32091 else 'rejected')
