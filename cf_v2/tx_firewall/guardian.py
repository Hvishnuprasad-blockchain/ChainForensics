"""Pause-only enrollment and read-only approval authority revalidation."""

from contextlib import closing
from dataclasses import dataclass

from eth_abi import encode
from web3 import Web3

from cf_v2.tx_firewall.abi_registry import runtime_digest
from cf_v2.tx_firewall.anchor import ChainConflict, block_hash, local_web3
from cf_v2.tx_firewall.approval import ApprovalError

WALLET_ABI = [
    {'type': 'function', 'name': name, 'stateMutability': 'view',
     'inputs': [{'name': f'arg{index}', 'type': kind} for index, kind in enumerate(inputs)],
     'outputs': [{'name': '', 'type': output}]}
    for name, inputs, output in (
        ('allowance', ('address', 'address'), 'uint256'),
        ('ownerOf', ('uint256',), 'address'),
        ('getApproved', ('uint256',), 'address'),
        ('isApprovedForAll', ('address', 'address'), 'bool'),
    )
]


@dataclass(frozen=True, slots=True)
class PauseCapability:
    target: str
    block_hash: str
    sender: str
    data: str = '0x8456cb59'  # pause()
    value: int = 0


@dataclass(frozen=True, slots=True)
class WalletCapability:
    target: str
    block_hash: str
    sender: str
    data: str


class AuthorityReview:
    def __init__(self, endpoint, workflow, *, contracts, wallet_accounts):
        self.eth = local_web3(endpoint).eth
        self.workflow = workflow
        self.contracts = {Web3.to_checksum_address(address): digest for address, digest in contracts.items()}
        self.wallet_accounts = frozenset(Web3.to_checksum_address(address) for address in wallet_accounts)

    def _head(self):
        expected = self.workflow.scope
        if (self.eth.chain_id != expected['chain_id']
                or block_hash(self.eth.get_block(0)) != expected['genesis']):
            raise ChainConflict('CHAIN_BINDING_CHANGED')
        return self.eth.get_block('latest')

    def _contract(self, target, abi, head):
        target = Web3.to_checksum_address(target)
        code = self.eth.get_code(target, block_identifier=head['number'])
        if not code or target not in self.contracts or runtime_digest(code.to_0x_hex()) != self.contracts[target]:
            raise ChainConflict('ACTION_TARGET_UNENROLLED')
        return self.eth.contract(address=target, abi=abi)

    def _canonical(self, head):
        if block_hash(self.eth.get_block('latest')) != block_hash(head):
            raise ChainConflict('ACTION_CHAIN_STATE_STALE')

    def _wallet(self, action, account, head):
        operator = Web3.to_checksum_address(action['spender'])
        if account not in self.wallet_accounts:
            raise ApprovalError('WALLET_AUTHORITY_UNAVAILABLE', 403)
        functions = self._contract(action['targets'][0], WALLET_ABI, head).functions
        height = head['number']
        variant = action['revocation']
        if variant == 'erc20_zero_allowance':
            granted = functions.allowance(account, operator).call(block_identifier=height) > 0
        elif variant == 'erc721_clear_token':
            token = int(action['token_id'])
            owner = functions.ownerOf(token).call(block_identifier=height)
            approved = functions.getApproved(token).call(block_identifier=height)
            permitted = owner == account or functions.isApprovedForAll(owner, account).call(block_identifier=height)
            granted = permitted and approved == operator
        else:
            granted = functions.isApprovedForAll(account, operator).call(block_identifier=height)
        if not granted:
            raise ApprovalError('WALLET_AUTHORITY_UNAVAILABLE', 403)

    def revocation(self, proposal_id, intended_account):
        """Review an already consumed approval without signing or dispatching a wallet action."""
        capability = self.wallet_capability(proposal_id, intended_account)
        return {'status': 'revalidated', 'execution': 'disabled', 'block_hash': capability.block_hash}

    def wallet_capability(self, proposal_id, intended_account):
        workflow = self.workflow
        account = Web3.to_checksum_address(intended_account)
        with closing(workflow.journal._connect()) as db:
            db.execute('BEGIN')
            workflow._active(db)
            proposal = workflow._proposal(db, proposal_id)
            use = db.execute('SELECT token,intent FROM v9_policy_consumed WHERE proposal=?',
                             (proposal_id,)).fetchone()
            if use is None:
                raise ApprovalError('APPROVAL_NOT_CONSUMED', 403)
            intent = workflow._decision(db, use[1])
            action = proposal['action']
            if (intent.get('token_id') != use[0] or intent.get('proposal') != proposal_id
                    or intent.get('actor') != proposal['approver'] or intent.get('action') != 'approval_consumed'
                    or intent.get('action_details') != action or action['name'] != 'revoke_approval'
                    or account.lower() != action['account']):
                raise ApprovalError('WALLET_ACTION_MISMATCH', 403)
            entry = workflow.enrollments[proposal['enrollment']]
        head = self._head()
        self._wallet(action, account, head)
        self._canonical(head)
        with workflow.projection.fenced(entry.incident) as evidence:
            with closing(workflow.journal._connect()) as db:
                workflow._active(db)
                now = int(workflow.clock())
                result = workflow._evaluate(entry, evidence, now)
                if result.status != 'recommended':
                    raise ApprovalError(result.reason)
                issued = db.execute('SELECT issued_event FROM v9_policy_tokens WHERE id=? AND proposal=?',
                                    (use[0], proposal_id)).fetchone()
                if issued is None or workflow._decision(db, issued[0])['expires'] <= now:
                    raise ApprovalError('TOKEN_EXPIRED')
        variant = action['revocation']
        if variant == 'erc20_zero_allowance':
            selector, types, args = '095ea7b3', ('address', 'uint256'), (action['spender'], 0)
        elif variant == 'erc721_clear_token':
            selector, types, args = '095ea7b3', ('address', 'uint256'), ('0x' + '00' * 20, int(action['token_id']))
        else:
            selector, types, args = 'a22cb465', ('address', 'bool'), (action['spender'], False)
        return WalletCapability(action['targets'][0], block_hash(head), account.lower(),
                                '0x' + selector + encode(types, args).hex())

    def pause_fixture(self, key, *, guardian, admin, abi, flags, disposable):
        """Return the exact fixture pause call. The reviewer has no signing or send method."""
        workflow = self.workflow
        if not disposable or flags.guardian != 'on' or not workflow.guardian_enrolled:
            raise ApprovalError('GUARDIAN_DISABLED', 403)
        guardian = Web3.to_checksum_address(guardian)
        admin = Web3.to_checksum_address(admin)
        entry = workflow.enrollments.get(key)
        if entry is None or entry.action.name != 'guardian_pause' or guardian == admin:
            raise ApprovalError('GUARDIAN_SCOPE_UNAUTHORIZED', 403)
        head = self._head()
        contract = self._contract(entry.action.targets[0], abi, head)
        roles = contract.functions
        height = head['number']
        if (roles.guardian().call(block_identifier=height) != guardian
                or roles.admin().call(block_identifier=height) != admin
                or roles.paused().call(block_identifier=height)):
            raise ApprovalError('GUARDIAN_SCOPE_UNAUTHORIZED', 403)
        self._canonical(head)
        with workflow.projection.fenced(entry.incident) as evidence:
            with closing(workflow.journal._connect()) as db:
                workflow._active(db)
                result = workflow._evaluate(entry, evidence, int(workflow.clock()))
                if result.status != 'recommended':
                    raise ApprovalError(result.reason)
        return PauseCapability(contract.address, block_hash(head), guardian)
