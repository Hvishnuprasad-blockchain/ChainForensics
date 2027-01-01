"""Scoped PolicyLedger transport and single-stream reconciliation worker."""

import asyncio
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import dataclass
from time import monotonic
from urllib.parse import urlsplit

from eth_abi import decode
from eth_abi.exceptions import DecodingError
from hexbytes import HexBytes
from requests import RequestException, Session
from web3 import Web3
from web3.exceptions import TransactionNotFound, Web3Exception
from web3.logs import DISCARD

from cf_v2.canonical import parse_json
from cf_v2.hash_provider import ALGORITHM_IDS, Digest, PayloadType
from cf_v2.ledger_client import _digest, digest_ref
from cf_v2.tx_firewall.abi_registry import runtime_digest
from cf_v2.tx_firewall.decoder import binary, fixed_hex, quantity
from cf_v2.tx_firewall.journal import JournalUnavailable
from cf_v2.tx_firewall.migration import audit, migrate, status, submission_held

RPC_FAILURE = (RequestException, Web3Exception, OSError)
CONFIRMATIONS = 3
_BATCH_READ_METHODS = frozenset({'eth_chainId', 'eth_getBlockByNumber', 'eth_getCode',
                                 'eth_call', 'eth_getTransactionCount'})


class ChainConflict(RuntimeError):
    pass


def local_web3(endpoint, *, session=None):
    target = urlsplit(endpoint)
    if (target.scheme != 'http' or target.hostname != '127.0.0.1' or not target.port
            or target.netloc != f'127.0.0.1:{target.port}' or target.path not in ('', '/')
            or target.query or target.fragment):
        raise ValueError('Policy workers require a private numeric loopback node')
    session = Session() if session is None else session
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
        self._session = Session()
        self.web3 = local_web3(endpoint, session=self._session)
        self._endpoint = endpoint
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
        self._prepared = None
        self._read_selectors = {
            name: self.contract.encode_abi(name) for name in ('admin', 'writer', 'algorithm', 'position', 'head')
        }

    def _read_batch(self, calls):
        """Bounded local read-only RPC group, correlated independently of response order."""
        if not 1 <= len(calls) <= 6 or any(method not in _BATCH_READ_METHODS for method, _ in calls):
            raise ValueError('Invalid read-only batch')
        body = [{'jsonrpc': '2.0', 'id': index, 'method': method, 'params': params}
                for index, (method, params) in enumerate(calls)]
        deadline = monotonic() + 2
        with self._session.post(self._endpoint, json=body, timeout=2, allow_redirects=False,
                                headers={'Accept-Encoding': 'identity'}, stream=True) as response:
            if (monotonic() >= deadline or response.status_code != 200
                    or response.headers.get('content-encoding', 'identity') != 'identity'):
                raise RequestException('Policy read batch transport failure')
            raw = bytearray()
            for chunk in response.iter_content(chunk_size=16_384):
                if monotonic() >= deadline:
                    raise RequestException('Policy read batch deadline exceeded')
                raw.extend(chunk)
                if len(raw) > 2 * 1024**2:
                    raise RequestException('Policy read batch response limit exceeded')
        try:
            replies = parse_json(bytes(raw))
            if type(replies) is not list or len(replies) != len(calls):
                raise ValueError('Incomplete batch')
            results = {}
            for item in replies:
                if (type(item) is not dict or item.get('jsonrpc') != '2.0' or type(item.get('id')) is not int
                        or not 0 <= item['id'] < len(calls) or item['id'] in results
                        or 'result' not in item or 'error' in item):
                    raise ValueError('Invalid batch member')
                results[item['id']] = item['result']
            return [results[index] for index in range(len(calls))]
        except (ValueError, KeyError) as fault:
            raise RequestException('Invalid policy read batch response') from fault

    def _state_at(self, head):
        height = hex(head['number'])
        names = ('position', 'head') if self._roles_verified else ('position', 'head', 'admin', 'writer', 'algorithm')
        calls = [('eth_getCode', [self.contract.address, height])]
        calls.extend(('eth_call', [{'to': self.contract.address, 'data': self._read_selectors[name]}, height])
                     for name in names)
        code, position, digest, *roles = self._read_batch(calls)
        try:
            if runtime_digest(code) != self.binding['runtime']:
                raise ChainConflict('LEDGER_BINDING_CHANGED')
            if roles:
                admin, writer = (decode(('address',), binary(value, 32))[0] for value in roles[:2])
                algorithm = decode(('uint8',), binary(roles[2], 32))[0]
                if (admin, writer, algorithm) != (self.binding['admin'].lower(), self.binding['writer'].lower(),
                                                   self.binding['algorithm']):
                    raise ChainConflict('LEDGER_BINDING_CHANGED')
            return (decode(('uint64',), binary(position, 32))[0],
                    _digest(decode(('uint8', 'bytes32', 'bytes32'), binary(digest, 96))))
        except (DecodingError, ValueError) as fault:
            raise ChainConflict('LEDGER_STATE_MALFORMED') from fault

    def sample(self):
        chain, genesis, latest = self._read_batch((
            ('eth_chainId', []), ('eth_getBlockByNumber', ['0x0', False]),
            ('eth_getBlockByNumber', ['latest', False]),
        ))
        try:
            head = {'number': quantity(latest['number']), 'hash': HexBytes(fixed_hex(latest['hash'], 32))}
            chain_matches = (quantity(chain) == self.binding['chain_id']
                             and fixed_hex(genesis['hash'], 32) == self.binding['genesis'])
        except (ValueError, TypeError, KeyError) as fault:
            raise ChainConflict('CHAIN_STATE_MALFORMED') from fault
        if not chain_matches:
            raise ChainConflict('CHAIN_BINDING_CHANGED')
        position, digest = self._state_at(head)
        self.check_sample(head)
        # These roles and the algorithm are immutable in the verified runtime.
        self._roles_verified = True
        return head, position, digest

    def check_sample(self, head):
        if self.eth.get_block(head['number'])['hash'] != head['hash']:
            raise ChainConflict('CANONICAL_SAMPLE_CHANGED')

    def _nonce_reads(self):
        return tuple(('eth_getTransactionCount', [self.signer.address, block]) for block in ('latest', 'pending'))

    def nonce(self):
        try:
            return tuple(map(quantity, self._read_batch(self._nonce_reads())))
        except ValueError as fault:
            raise ChainConflict('WRITER_NONCE_MALFORMED') from fault

    def fee(self):
        return self.eth.gas_price

    def prepare(self, item, nonce, fee):
        inputs = (item, nonce, fee)
        # Reuse only bytes generated by this transport for the exact same commitment.
        # A restarted worker signs again before comparing against the durable row.
        if self._prepared is not None and self._prepared[0] == inputs:
            return self._prepared[1]
        data = self.contract.encode_abi('anchor', args=[item.position, digest_ref(item.identity),
                                                       digest_ref(item.previous), digest_ref(item.evidence)])
        signed = self.signer.sign_transaction({'chainId': self.binding['chain_id'], 'to': self.contract.address,
                                               'nonce': nonce, 'gas': 200_000, 'gasPrice': fee,
                                               'value': 0, 'data': data})
        result = signed.hash.to_0x_hex(), bytes(signed.raw_transaction)
        self._prepared = inputs, result
        return result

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
        latest, pending, sampled = self._read_batch(
            (*self._nonce_reads(), ('eth_getBlockByNumber', ['latest', False])))
        try:
            nonces_match = (quantity(latest), quantity(pending)) == (row['nonce'], row['nonce'])
            current_hash = fixed_hex(sampled['hash'], 32)
        except (ValueError, TypeError, KeyError) as fault:
            raise ChainConflict('SEND_PRECONDITION_MALFORMED') from fault
        if not nonces_match:
            raise ChainConflict('SEND_PRECONDITION_CHANGED')
        # The validated ledger binding and position apply only to this exact head.
        if current_hash != block_hash(head):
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
            included = db.execute("SELECT o.*, d.decision_id,d.digest,d.payload,p.digest AS prior_digest "
                                  "FROM v9_anchor_outbox o JOIN v9_decisions d USING(position) "
                                  "LEFT JOIN v9_decisions p ON p.position=o.position-1 "
                                  "WHERE o.state='included' ORDER BY o.position").fetchall()
            pending = db.execute("SELECT o.*, d.decision_id,d.digest,d.payload,p.digest AS prior_digest "
                                 "FROM v9_anchor_outbox o JOIN v9_decisions d USING(position) "
                                 "LEFT JOIN v9_decisions p ON p.position=o.position-1 "
                                 "WHERE o.state NOT IN ('finalized','included') "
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

    def submission_held(self):
        """Latch the backlog hold while the anchor worker continues to reconcile it."""
        health = self.health()
        if health['hold']:
            return True
        with closing(self.journal._connect()) as db:
            if submission_held(db):
                return True
        if health['enforce_backlog_hold']:
            with self.journal._write() as db:
                if not submission_held(db):
                    audit(db, self.journal, None, 'enforce_hold', 'ENFORCE_BACKLOG_HOLD')
            return True
        return False

    def release_backlog(self, expected_position, expected_digest):
        """Release a drained enforce backlog against an explicit canonical checkpoint."""
        with self._lease():
            hold, final, included, pending = self._rows()
            if hold or pending or included:
                raise JournalUnavailable('Anchor journal still needs reconciliation')
            head, position, digest = self.transport.sample()
            self._check_final(head, final)
            local = (final['position'], tagged(final['digest'])) if final else (0, None)
            if (position, digest) != local or local != (expected_position, expected_digest):
                raise JournalUnavailable('Backlog checkpoint does not match canonical ledger')
            with self.journal._write() as db:
                if not submission_held(db):
                    raise JournalUnavailable('There is no enforce backlog hold')
                audit(db, self.journal, position, 'enforce_release', 'CHECKPOINT_RECONCILED')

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
