"""Local operator entry points for enrolled pause and revocation actions."""

import asyncio
from contextlib import closing
from time import monotonic
from uuid import uuid4

from eth_account import Account

from cf_v2.tx_firewall.anchor import RPC_FAILURE, ChainConflict
from cf_v2.tx_firewall.approval import ApprovalError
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
        identity = enrollment_digest({'scope': self.workflow.scope, 'incident': entry.incident,
                                      'revision': entry.revision, 'action': entry.action.payload()})
        journal = self.workflow.journal
        with journal._write() as db:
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

        reply = await self.app._screen(request, uuid4().hex, deadline, MAX_RESPONSE, recheck)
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
        except (ApprovalError, ChainConflict, *RPC_FAILURE):
            return await asyncio.to_thread(self._finish, identity, operator, 'held')
        request = {'jsonrpc': '2.0', 'id': identity, 'method': 'eth_sendRawTransaction',
                   'params': [signed.raw_transaction.to_0x_hex()]}
        try:
            reply = await self.app.upstream.exchange(request, deadline, MAX_RESPONSE)
        except UpstreamError:
            return await asyncio.to_thread(self._finish, identity, operator, 'submission_unknown', tx_hash)
        if 'error' in reply:
            return await asyncio.to_thread(self._finish, identity, operator, 'rejected')
        outcome = 'submitted' if reply['result'] == tx_hash else 'submission_unknown'
        return await asyncio.to_thread(self._finish, identity, operator, outcome, tx_hash)
