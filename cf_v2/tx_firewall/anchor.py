"""Scoped PolicyLedger transport and single-stream reconciliation worker."""

import asyncio
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

from requests import RequestException, Session
from web3 import Web3
from web3.exceptions import TransactionNotFound, Web3Exception
from web3.logs import DISCARD

from cf_v2.canonical import parse_json
from cf_v2.hash_provider import ALGORITHM_IDS, Digest, PayloadType
from cf_v2.ledger_client import _digest, digest_ref
from cf_v2.tx_firewall.abi_registry import runtime_digest
from cf_v2.tx_firewall.journal import JournalUnavailable
from cf_v2.tx_firewall.migration import audit, migrate, status

RPC_FAILURE = (RequestException, Web3Exception, OSError)
CONFIRMATIONS = 3


class ChainConflict(RuntimeError):
    pass


def local_web3(endpoint):
    target = urlsplit(endpoint)
    if (target.scheme != 'http' or target.hostname != '127.0.0.1' or not target.port
            or target.netloc != f'127.0.0.1:{target.port}' or target.path not in ('', '/')
            or target.query or target.fragment):
        raise ValueError('Policy workers require a private numeric loopback node')
    session = Session()
    session.trust_env = False
    return Web3(Web3.HTTPProvider(endpoint, session=session, exception_retry_configuration=None,
                                  request_kwargs={'timeout': 2, 'allow_redirects': False}))


def block_hash(block):
    return block['hash'].to_0x_hex().lower()


def tagged(value):
    if value is None:
        return None
    algorithm, digest = value.split(':', 1)
    return Digest(algorithm, digest)


@dataclass(frozen=True, slots=True)
class Commitment:
    position: int
    identity: Digest
    previous: Digest | None
    evidence: Digest


class PolicyTransport:
    def __init__(self, endpoint, key, *, scope, address, abi, admin, writer, runtime_sha512, algorithm):
        self.web3 = local_web3(endpoint)
        self.signer = self.web3.eth.account.from_key(key)
        writer = Web3.to_checksum_address(writer)
        admin = Web3.to_checksum_address(admin)
        if writer != self.signer.address or writer == admin:
            raise ValueError('PolicyLedger signer requires separate writer enrollment')
        self.contract = self.web3.eth.contract(address=Web3.to_checksum_address(address), abi=abi)
        self.binding = dict(scope) | {'ledger': self.contract.address, 'admin': admin, 'writer': writer,
                                      'runtime': runtime_sha512, 'algorithm': ALGORITHM_IDS[algorithm]}
        self.eth = self.web3.eth
        self._roles_verified = False

    def sample(self):
        if (self.eth.chain_id != self.binding['chain_id']
                or block_hash(self.eth.get_block(0)) != self.binding['genesis']):
            raise ChainConflict('CHAIN_BINDING_CHANGED')
        head = self.eth.get_block('latest')
        height = head['number']
        functions = self.contract.functions
        code = self.eth.get_code(self.contract.address, block_identifier=height)
        if runtime_digest(code.to_0x_hex()) != self.binding['runtime']:
            raise ChainConflict('LEDGER_BINDING_CHANGED')
        if not self._roles_verified and (
                functions.admin().call(block_identifier=height) != self.binding['admin']
                or functions.writer().call(block_identifier=height) != self.binding['writer']
                or functions.algorithm().call(block_identifier=height) != self.binding['algorithm']):
            raise ChainConflict('LEDGER_BINDING_CHANGED')
        position = functions.position().call(block_identifier=height)
        digest = _digest(functions.head().call(block_identifier=height))
        self.check_sample(head)
        # These roles and the algorithm are immutable in the verified runtime.
        self._roles_verified = True
        return head, position, digest

    def check_sample(self, head):
        if self.eth.get_block(head['number'])['hash'] != head['hash']:
            raise ChainConflict('CANONICAL_SAMPLE_CHANGED')

    def nonce(self):
        return (self.eth.get_transaction_count(self.signer.address, 'latest'),
                self.eth.get_transaction_count(self.signer.address, 'pending'))

    def fee(self):
        return self.eth.gas_price

    def prepare(self, item, nonce, fee):
        data = self.contract.encode_abi('anchor', args=[item.position, digest_ref(item.identity),
                                                       digest_ref(item.previous), digest_ref(item.evidence)])
        signed = self.signer.sign_transaction({'chainId': self.binding['chain_id'], 'to': self.contract.address,
                                               'nonce': nonce, 'gas': 200_000, 'gasPrice': fee,
                                               'value': 0, 'data': data})
        return signed.hash.to_0x_hex(), bytes(signed.raw_transaction)

    def known(self, identity):
        try:
            tx = self.eth.get_transaction(identity)
        except TransactionNotFound:
            return False
        if tx['blockNumber'] is not None and self.eth.get_transaction_receipt(identity)['status'] != 1:
            raise ChainConflict('POLICY_ANCHOR_REVERTED')
        return True

    def publish(self, item, row, head):
        if self.prepare(item, row['nonce'], row['fee']) != (row['tx'], row['raw']):
            raise ChainConflict('PREPARED_TRANSACTION_MISMATCH')
        if self.nonce() != (row['nonce'], row['nonce']):
            raise ChainConflict('SEND_PRECONDITION_CHANGED')
        # The validated ledger binding and position apply only to this exact head.
        if self.eth.get_block('latest')['hash'] != head['hash']:
            raise RequestException('Canonical head advanced before anchor dispatch')
        if self.eth.send_raw_transaction(row['raw']).to_0x_hex() != row['tx']:
            raise ChainConflict('TRANSACTION_ACKNOWLEDGEMENT_MISMATCH')

    def receipt(self, item, tx, head):
        try:
            receipt = self.eth.get_transaction_receipt(tx)
        except TransactionNotFound:
            return None
        height = receipt['blockNumber']
        if height > head['number'] or self.eth.get_block(height)['hash'] != receipt['blockHash']:
            return None
        events = self.contract.events.DecisionAnchored().process_receipt(receipt, errors=DISCARD)
        if (receipt['status'] != 1 or receipt['transactionHash'].to_0x_hex() != tx
                or receipt['to'] != self.contract.address or receipt['from'] != self.signer.address
                or len(events) != 1 or events[0]['address'] != self.contract.address):
            raise ChainConflict('POLICY_RECEIPT_MISMATCH')
        args = events[0]['args']
        if (args['position'], args['writer'], _digest(args['identity']), _digest(args['previous']),
                _digest(args['evidence'])) != (item.position, self.signer.address, item.identity,
                                               item.previous, item.evidence):
            raise ChainConflict('POLICY_EVENT_MISMATCH')
        self.check_sample(head)
        return height, receipt['blockHash'].to_0x_hex()


class AnchorWorker:
    def __init__(self, journal, transport, *, restored=False):
        self.journal = journal
        self.transport = transport
        if any(transport.binding[key] != journal.scope[key] for key in ('deployment', 'chain_id', 'genesis')):
            raise ValueError('Anchor worker enrollment disagrees with journal scope')
        if transport.binding['algorithm'] != ALGORITHM_IDS[journal.provider.algorithm]:
            raise ValueError('Anchor digest policy disagrees with journal')
        self.lock_path = journal.path.with_name(journal.path.name + '.anchor-lock')
        migrate(journal, transport.binding, restored=restored)

    @contextmanager
    def _lease(self):
        # Hold a separate SQLite reservation across bounded RPC calls. Process death releases it.
        with closing(sqlite3.connect(self.lock_path, timeout=0)) as lock:
            lock.execute('BEGIN IMMEDIATE')
            yield

    def _commitment(self, row):
        payload = row['payload']
        record = parse_json(payload)
        if (self.journal._digest(payload) != row['digest'] or record['position'] != row['position']
                or record['correlation'] != row['decision_id'] or record['scope'] != self.journal.scope
                or record['previous'] != row['prior_digest']):
            raise ChainConflict('LOCAL_DECISION_INTEGRITY')
        digest = self.journal.provider.digest(row['decision_id'].encode('ascii'), PayloadType.EVIDENCE)
        return Commitment(row['position'], digest, tagged(row['prior_digest']), tagged(row['digest']))

    def _rows(self):
        with closing(self.journal._connect()) as db:
            db.row_factory = sqlite3.Row
            db.execute('BEGIN')
            hold = db.execute('SELECT hold FROM v9_anchor_config').fetchone()[0]
            final = db.execute("SELECT o.*, d.digest FROM v9_anchor_outbox o JOIN v9_decisions d USING(position) "
                               "WHERE state='finalized' ORDER BY position DESC LIMIT 1").fetchone()
            candidates = "SELECT o.*, d.decision_id,d.digest,d.payload,p.digest AS prior_digest " \
                         "FROM v9_anchor_outbox o JOIN v9_decisions d USING(position) " \
                         "LEFT JOIN v9_decisions p ON p.position=o.position-1 "
            included = db.execute(candidates + "WHERE o.state='included' ORDER BY o.position").fetchall()
            pending = db.execute(candidates + "WHERE o.state NOT IN ('finalized','included') "
                                 "ORDER BY o.position LIMIT 32").fetchall()
        return hold, final, included, pending

    def _state(self, position, state, reason=None, *, receipt=None):
        with self.journal._write() as db:
            block, digest = receipt or (None, None)
            db.execute('UPDATE v9_anchor_outbox SET state=?,block=?,block_hash=? WHERE position=?',
                       (state, block, digest, position))
            audit(db, self.journal, position, state, reason)

    def _hold(self, reason, position):
        with self.journal._write() as db:
            if db.execute('SELECT hold FROM v9_anchor_config').fetchone()[0] is None:
                db.execute('UPDATE v9_anchor_config SET hold=?', (reason,))
                audit(db, self.journal, position, 'hold', reason)
        return 'hold'

    def _due(self, rows):
        first = rows[0]
        stamp = int(parse_json(first['payload'])['timestamp_ns'])
        return (first['state'] != 'pending' or len(rows) == 32 or any(row['critical'] for row in rows)
                or self.journal.clock() - stamp >= 1_000_000_000)

    def _check_final(self, head, final):
        if final and (final['block'] > head['number']
                      or block_hash(self.transport.eth.get_block(final['block'])) != final['block_hash']):
            raise ChainConflict('FINALIZED_ANCHOR_REORGANIZED')

    def _advance(self, rows, head, remote, digest):
        row = rows[0]
        item = self._commitment(row)
        if remote == item.position and digest == item.evidence and row['tx']:
            receipt = self.transport.receipt(item, row['tx'], head)
            if receipt is None:
                raise ChainConflict('CANONICAL_RECEIPT_UNAVAILABLE')
            if row['block_hash'] is not None and row['block_hash'] != receipt[1]:
                self._state(item.position, 'reorganization_correction', 'ANCHOR_REINCLUDED')
            state = 'finalized' if head['number'] - receipt[0] + 1 >= CONFIRMATIONS else 'included'
            if row['state'] != state or row['block_hash'] != receipt[1]:
                self._state(item.position, state, receipt=receipt)
            return state
        if remote != item.position - 1 or digest != item.previous:
            raise ChainConflict('UNEXPECTED_CANONICAL_LEDGER_HEAD')
        if row['block_hash'] is not None:
            self._state(item.position, 'reorganization_correction', 'ANCHOR_ORPHANED')
        if not self._due(rows):
            return 'pending'
        return self._send(item, row, head)

    def _included(self, rows, head, remote):
        for row in rows:
            position = row['position']
            if (position > remote or row['block'] > head['number']
                    or block_hash(self.transport.eth.get_block(row['block'])) != row['block_hash']):
                with self.journal._write() as db:
                    db.execute("UPDATE v9_anchor_outbox SET state='reorganization_correction',block=NULL,"
                               "block_hash=NULL WHERE state='included' AND position>=?", (position,))
                    for orphan in rows:
                        if orphan['position'] >= position:
                            audit(db, self.journal, orphan['position'], 'reorganization_correction', 'ANCHOR_ORPHANED')
                return 'reorganization_correction'
        first = rows[0]
        if head['number'] - first['block'] + 1 >= CONFIRMATIONS:
            item = self._commitment(first)
            receipt = self.transport.receipt(item, first['tx'], head)
            if receipt != (first['block'], first['block_hash']):
                raise ChainConflict('CANONICAL_RECEIPT_UNAVAILABLE')
            self._state(item.position, 'finalized', receipt=receipt)
            return 'finalized'
        return None

    def _send(self, item, row, head):
        if row['tx'] and self.transport.known(row['tx']):
            return 'submitted'
        latest, pending = self.transport.nonce()
        if latest != pending or (row['nonce'] is not None and row['nonce'] != latest):
            raise ChainConflict('WRITER_NONCE_UNRESOLVED')
        if row['tx'] is None:
            fee = self.transport.fee()
            tx, raw = self.transport.prepare(item, latest, fee)
            with self.journal._write() as db:
                db.execute("UPDATE v9_anchor_outbox SET state='prepared',nonce=?,fee=?,tx=?,raw=? WHERE position=?",
                           (latest, fee, tx, raw, item.position))
                audit(db, self.journal, item.position, 'prepared')
            return 'prepared'
        self._state(item.position, 'submission_unknown', 'SEND_INTENT')
        self.transport.publish(item, row, head)
        self._state(item.position, 'submitted')
        return 'submitted'

    def step(self):
        """Service one advancement. Leave ambiguous sends recoverable by their exact signed hash."""
        position = None
        try:
            with self._lease():
                hold, final, included, rows = self._rows()
                if hold:
                    return 'hold'
                try:
                    if rows or included or final:
                        head, remote, digest = self.transport.sample()
                        self._check_final(head, final)
                        if included:
                            position = included[0]['position']
                            advanced = self._included(included, head, remote)
                            if advanced:
                                return advanced
                        if rows:
                            position = rows[0]['position']
                            return self._advance(rows, head, remote, digest)
                        tip = included[-1] if included else final
                        if remote != tip['position'] or digest != tagged(tip['digest']):
                            raise ChainConflict('UNEXPECTED_CANONICAL_LEDGER_HEAD')
                        return 'included' if included else 'idle'
                    return 'idle'
                except ChainConflict as fault:
                    return self._hold(str(fault), position)
        except RPC_FAILURE:
            return 'degraded'
        except (sqlite3.Error, JournalUnavailable):
            return 'unavailable'

    def health(self):
        return status(self.journal)

    def release_restored(self, expected_position, expected_digest):
        """Release a restored journal only after the operator's checkpoint is confirmed."""
        with self._lease():
            hold, final, included, pending = self._rows()
            if hold != 'RESTORED_HOLD' or included or any(row['state'] != 'pending' for row in pending):
                raise JournalUnavailable('Restored worker requires manual reconciliation')
            self.journal.verify()
            head, position, digest = self.transport.sample()
            self._check_final(head, final)
            local = (final['position'], tagged(final['digest'])) if final else (0, None)
            if (position, digest) != local or (position, digest) != (expected_position, expected_digest):
                raise JournalUnavailable('Restored checkpoint does not match canonical ledger')
            with self.journal._write() as db:
                db.execute('UPDATE v9_anchor_config SET hold=NULL WHERE hold=?', ('RESTORED_HOLD',))
                audit(db, self.journal, position, 'restored', 'CHECKPOINT_RECONCILED')

    async def run(self):
        """Schedule separately from RPC forwarding and service critical work promptly."""
        while True:
            state = await asyncio.to_thread(self.step)
            await asyncio.sleep(0 if state in ('prepared', 'finalized') else 0.1)
