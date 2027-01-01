"""Loopback HTTP JSON-RPC transport and provisional monitor observations."""

import asyncio
import ipaddress
import json
import sqlite3
from collections import Counter, deque
from dataclasses import dataclass
from decimal import Decimal
from hmac import compare_digest
from time import monotonic
from uuid import uuid4

import httpx

from cf_v2.tx_firewall.decoder import DecodeError, SEND_METHODS, binary, decode_submission, fixed_hex, quantity
from cf_v2.tx_firewall.journal import JournalUnavailable
from cf_v2.tx_firewall.rate_limit import Source
from cf_v2.tx_firewall.rules import evaluate
from cf_v2.tx_firewall.simulation import Simulation, post_increase, simulate

MAX_REQUEST = 256 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
MAX_BATCH = 16
REQUEST_TIMEOUT = 5
UPSTREAM_TIMEOUT = 2
PASS_METHODS = frozenset({
    'eth_chainId', 'net_version', 'web3_clientVersion', 'eth_accounts', 'eth_blockNumber',
    'eth_getBlockByNumber', 'eth_getBlockByHash', 'eth_getBalance', 'eth_getCode',
    'eth_getTransactionCount', 'eth_getTransactionByHash', 'eth_getTransactionReceipt', 'eth_getLogs',
    'eth_call', 'eth_estimateGas', 'eth_gasPrice', 'eth_maxPriorityFeePerGas', 'eth_feeHistory',
})


class InvalidJSON(ValueError):
    pass


class UpstreamError(ValueError):
    pass


def _pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InvalidJSON()
    return result


def _invalid_constant(_):
    raise InvalidJSON()


def read_json(raw):
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs, parse_float=Decimal,
                       parse_constant=_invalid_constant)
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > 32:
            raise InvalidJSON()
        if isinstance(item, str):
            item.encode('utf-8')
        elif isinstance(item, dict):
            for key, nested in item.items():
                key.encode('utf-8')
                pending.append((nested, depth + 1))
        elif isinstance(item, list):
            pending.extend((nested, depth + 1) for nested in item)
    return value


def _json(value):
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, dict):
        return '{' + ','.join(f'{json.dumps(key, ensure_ascii=False)}:{_json(item)}' for key, item in value.items()) + '}'
    if isinstance(value, list):
        return '[' + ','.join(map(_json, value)) + ']'
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False)


def _error(request_id, code, message, **details):
    error = {'code': code, 'message': message}
    if details:
        error['data'] = details
    return {'jsonrpc': '2.0', 'id': request_id, 'error': error}


def _has_id(value):
    return type(value) in (str, int, type(None))


def _validate_reply(value, request_id):
    if (type(value) is not dict or value.get('jsonrpc') != '2.0' or 'id' not in value
            or type(value['id']) is not type(request_id) or value['id'] != request_id
            or ('error' in value) == ('result' in value)):
        raise UpstreamError()
    if 'error' in value:
        error = value['error']
        if type(error) is not dict or type(error.get('code')) is not int or type(error.get('message')) is not str:
            raise UpstreamError()
    return value


class LocalUpstream:
    def __init__(self, endpoint, *, transport=None):
        url = httpx.URL(endpoint)
        if (url.scheme != 'http' or url.host != '127.0.0.1' or not url.port or url.path != '/'
                or url.query or url.fragment or url.userinfo):
            raise ValueError('The upstream must be a dedicated numeric loopback HTTP endpoint')
        self.endpoint = url
        self.session = httpx.AsyncClient(transport=transport, trust_env=False, follow_redirects=False,
                                         timeout=UPSTREAM_TIMEOUT, limits=httpx.Limits(max_connections=18))

    async def exchange(self, request, deadline, response_limit=MAX_RESPONSE):
        try:
            async with asyncio.timeout(min(UPSTREAM_TIMEOUT, deadline - monotonic())):
                async with self.session.stream('POST', self.endpoint, headers={
                    'Content-Type': 'application/json', 'Accept-Encoding': 'identity',
                }, content=_json(request).encode('utf-8')) as response:
                    if response.is_redirect or response.headers.get('content-encoding', 'identity') != 'identity':
                        raise UpstreamError()
                    if 'id' not in request:
                        if not response.is_success:
                            raise UpstreamError()
                        return None
                    data = bytearray()
                    async for chunk in response.aiter_raw(chunk_size=16 * 1024):
                        data.extend(chunk)
                        if len(data) > response_limit:
                            raise UpstreamError()
                    reply = _validate_reply(read_json(data), request['id'])
                    if ((not response.is_success and 'error' not in reply)
                            or len(_json(reply).encode('utf-8')) > response_limit):
                        raise UpstreamError()
                    return reply
        except (httpx.HTTPError, TimeoutError, ValueError, RecursionError, ArithmeticError):
            raise UpstreamError() from None

    async def read(self, method, params, deadline):
        reply = await self.exchange({'jsonrpc': '2.0', 'id': uuid4().hex, 'method': method, 'params': params}, deadline)
        if 'error' in reply:
            raise UpstreamError()
        return reply['result']


@dataclass(frozen=True, slots=True)
class Enrollment:
    deployment: str
    chain_id: int
    genesis: str
    senders: frozenset[str]
    managed: frozenset[str]
    credential: bytes
    principal: str = 'local-client'


class MonitorProxy:
    def __init__(self, upstream, enrollment, registry, authority, *, queue_size=1024, policy=None, journal=None):
        self.upstream = upstream
        self.enrollment = enrollment
        self.registry = registry
        self.authority = authority
        self.policy = policy
        self.journal = journal
        self.journal_ready = False
        self.queue = asyncio.Queue(maxsize=queue_size)
        self.recent = deque(maxlen=64)
        self.metrics = Counter({'queued': 0, 'completed': 0, 'gaps': 0, 'durable': 0, 'upstream_errors': 0})
        self.worker = None
        self.active = asyncio.Semaphore(16)
        self.admitted = 0

    async def start(self):
        deadline = monotonic() + REQUEST_TIMEOUT
        chain = await self.upstream.read('eth_chainId', [], deadline)
        genesis = await self.upstream.read('eth_getBlockByNumber', ['0x0', False], deadline)
        accounts = await self.upstream.read('eth_accounts', [], deadline)
        if (quantity(chain) != self.enrollment.chain_id or type(genesis) is not dict
                or quantity(genesis.get('number')) != 0
                or fixed_hex(genesis.get('hash'), 32) != self.enrollment.genesis
                or type(accounts) is not list or len(accounts) != len(self.enrollment.managed)
                or {fixed_hex(address, 20) for address in accounts} != self.enrollment.managed):
            raise ValueError('Upstream enrollment mismatch')
        if self.journal is not None:
            try:
                await asyncio.to_thread(self.journal.initialize)
                self.journal_ready = True
            except (OSError, sqlite3.Error, JournalUnavailable):
                pass  # A journal fault must not prevent the monitor listener from forwarding.
        self.worker = asyncio.create_task(self._worker())

    async def _submission(self, request):
        method = request['method']
        tx = await asyncio.to_thread(decode_submission, method, request.get('params'), self.enrollment.chain_id)
        senders = self.enrollment.managed if method == 'eth_sendTransaction' else self.enrollment.senders
        if tx.sender not in senders:
            raise DecodeError('unsupported', 'SENDER_OUTSIDE_ENROLLMENT')
        return tx

    async def _observe(self, tx, deadline):
        if deadline <= monotonic():
            raise UpstreamError()
        head = await self.upstream.read('eth_getBlockByNumber', ['latest', False], deadline)
        number = hex(quantity(head['number']))
        block_hash = fixed_hex(head['hash'], 32)
        code = await self.upstream.read('eth_getCode', [tx.target, number], deadline)
        binary(code, 48 * 1024)
        call = await asyncio.to_thread(self.registry.decode, tx, code, block_hash)
        allowance = None
        simulation = None
        if self.policy is not None:
            if call.standard == 'erc20' and call.operation == 'increaseAllowance':
                allowance = await post_increase(self.upstream, tx, call, number, deadline)
            if self.policy.simulation != 'off':
                simulation = await simulate(self.upstream, tx, call, number, deadline)
        check = await self.upstream.read('eth_getBlockByNumber', [number, False], deadline)
        if fixed_hex(check['hash'], 32) != block_hash or quantity(check['number']) != quantity(number):
            raise DecodeError('unavailable', 'STALE_STATE')
        return call, allowance, simulation

    async def _record(self, result, tx, call, allowance, simulation):
        faults = (result['reason'],) if 'reason' in result else ()
        if simulation is None and self.policy is not None and self.policy.simulation != 'off':
            simulation = Simulation('unavailable', None, faults[0] if faults else 'SIMULATION_UNAVAILABLE')
        if self.journal_ready:
            try:
                source = Source(self.enrollment.deployment, self.enrollment.chain_id, self.enrollment.genesis,
                                self.enrollment.principal, tx.sender) if tx else None
                record = await asyncio.to_thread(self.journal.append, result, self.policy, tx, call, source=source,
                                                 allowance=allowance, simulation=simulation, faults=faults)
                self.metrics['durable'] += 1
                result.update(durability=record['durability'], anchor_status=record['anchor_status'],
                              recommendation=record['recommendation'], faults=record['faults'],
                              enforcement_outcome=record['enforcement_outcome'])
                return
            except (OSError, sqlite3.Error, JournalUnavailable):
                pass
        decision = await asyncio.to_thread(evaluate, self.policy, tx, call, allowance=allowance,
                                           simulation=simulation, faults=(*faults, 'JOURNAL_UNAVAILABLE'))
        self.metrics['gaps'] += 1
        result.update(recommendation=decision.recommendation, faults=list(decision.faults),
                      evidence_gap='MONITOR_EVIDENCE_GAP', enforcement_outcome='observed_only')

    async def _worker(self):
        while True:
            request, correlation, admitted_at, outcome = await self.queue.get()
            result = {'correlation': correlation, 'method': request['method'], 'durability': 'provisional',
                      'transport_outcome': outcome}
            try:
                tx = call = allowance = simulation = None
                try:
                    tx = await self._submission(request)
                    call, allowance, simulation = await self._observe(tx, admitted_at + REQUEST_TIMEOUT)
                    result.update(status='decoded', standard=call.standard, operation=call.operation,
                                  block_hash=call.block_hash, registry_version=call.registry_version)
                except DecodeError as fault:
                    result.update(status=fault.status, reason=fault.reason)
                except (UpstreamError, ValueError, KeyError, TypeError):
                    result.update(status='unavailable', reason='STATE_UNAVAILABLE')
                await self._record(result, tx, call, allowance, simulation)
            except asyncio.CancelledError:
                self.metrics['gaps'] += 1
                raise
            except Exception:
                self.metrics['gaps'] += 1
                result.update(status='missing', reason='MONITOR_EVIDENCE_GAP', durability='none')
            finally:
                self.queue.task_done()
            self.metrics['completed'] += int(result['status'] != 'missing')
            self.recent.append(result)

    async def _member(self, request, correlation, deadline, response_limit):
        if type(request) is not dict:
            return _error(None, -32600, 'Invalid Request')
        request_id = request.get('id')
        method = request.get('method')
        if request.get('jsonrpc') != '2.0' or not isinstance(method, str) or not _has_id(request_id):
            return _error(request_id if _has_id(request_id) else None, -32600, 'Invalid Request')
        notification = 'id' not in request
        if 'params' in request and type(request['params']) not in (dict, list):
            reply = _error(request_id, -32602, 'Invalid params')
        elif method not in PASS_METHODS and method not in SEND_METHODS:
            reply = _error(request_id, -32601, 'Method not found')
        elif deadline <= monotonic():
            self.metrics['upstream_errors'] += 1
            reply = _error(request_id, -32092, 'Upstream transport unavailable',
                           reason='UPSTREAM_UNAVAILABLE', correlation=correlation)
        elif method in SEND_METHODS and self.enforce_available:
            reply = await self._enforce(request, correlation, deadline, response_limit)
        else:
            try:
                # Observation starts after dispatch and cannot gate it.
                reply = await self.upstream.exchange(request, deadline, response_limit)
                outcome = ('notification_dispatched' if reply is None else
                           'upstream_rejected' if 'error' in reply else 'upstream_accepted')
                if method == 'eth_accounts' and reply and 'result' in reply:
                    accounts = reply['result']
                    if (type(accounts) is not list or len(accounts) != len(self.enrollment.managed)
                            or {fixed_hex(account, 20) for account in accounts} != self.enrollment.managed):
                        raise UpstreamError()
            except (UpstreamError, DecodeError):
                self.metrics['upstream_errors'] += 1
                outcome = 'acknowledgement_unknown'
                reason = 'SUBMISSION_UNKNOWN' if method in SEND_METHODS else 'UPSTREAM_UNAVAILABLE'
                reply = _error(request_id, -32092, 'Upstream transport unavailable', reason=reason,
                               correlation=correlation)
            if method in SEND_METHODS:
                try:
                    self.queue.put_nowait((request, correlation, monotonic(), outcome))
                    self.metrics['queued'] += 1
                except asyncio.QueueFull:
                    self.metrics['gaps'] += 1
                    self.recent.append({'correlation': correlation, 'method': method, 'status': 'missing',
                                        'reason': 'MONITOR_EVIDENCE_GAP', 'durability': 'none'})
        return None if notification else reply

    enforce_available = False

    def _health(self):
        return {'mode': 'monitor', 'enforce_available': False,
                'evidence': 'local_unanchored' if self.journal_ready else 'provisional_only',
                'policy_ready': self.policy is not None, 'prior_process_gaps': 'unknown',
                'pending': self.queue.qsize(), 'counts': dict(self.metrics), 'recent': list(self.recent)}

    async def _dispatch(self, raw, deadline):
        try:
            value = read_json(raw)
        except (ValueError, RecursionError, ArithmeticError):
            return 200, _error(None, -32700, 'Parse error')
        correlation = uuid4().hex
        if isinstance(value, list):
            if not value:
                return 200, _error(None, -32600, 'Invalid Request')
            if len(value) > MAX_BATCH:
                return 413, _error(None, -32600, 'Batch limit exceeded')
            replies = []
            remaining = MAX_RESPONSE - MAX_REQUEST - 4096  # Reserve original IDs and local errors.
            for index, member in enumerate(value):
                reply = await self._member(member, f'{correlation}.{index}', deadline, max(0, remaining))
                if reply is not None:
                    replies.append(reply)
                    remaining -= len(_json(reply).encode('utf-8')) + 1
            return (200, replies) if replies else (204, None)
        reply = await self._member(value, f'{correlation}.0', deadline, MAX_RESPONSE)
        return (200, reply) if reply is not None else (204, None)

    async def _send(self, send, status, payload=None):
        raw = b'' if payload is None else _json(payload).encode('utf-8')
        if len(raw) > MAX_RESPONSE:
            status, raw = 502, b'{"jsonrpc":"2.0","id":null,"error":{"code":-32092,"message":"Response limit exceeded"}}'
        await send({'type': 'http.response.start', 'status': status, 'headers': [
            (b'content-type', b'application/json'), (b'cache-control', b'no-store'),
            (b'content-length', str(len(raw)).encode('ascii')),
        ]})
        await send({'type': 'http.response.body', 'body': raw})

    async def _http(self, scope, receive, send):
        headers = scope['headers']
        authority = [value for key, value in headers if key == b'host']
        supplied = [value for key, value in headers if key == b'authorization']
        try:
            local = ipaddress.ip_address(scope['client'][0]).is_loopback
        except (KeyError, ValueError, TypeError):
            local = False
        if not local or authority != [self.authority]:
            await self._send(send, 403)
            return
        if len(supplied) != 1 or not compare_digest(supplied[0], b'Bearer ' + self.enrollment.credential):
            await self._send(send, 401)
            return
        method, path = scope['method'], scope['path']
        if method == 'GET' and path == '/health':
            await self._send(send, 200, self._health())
            return
        if method != 'POST' or path != '/' or scope.get('query_string'):
            await self._send(send, 405 if path == '/' else 404)
            return
        if self.admitted >= 80:
            await self._send(send, 503, _error(None, -32092, 'Transport overloaded'))
            return
        deadline = monotonic() + REQUEST_TIMEOUT
        self.admitted += 1
        acquired = False
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT):
                await self.active.acquire()
                acquired = True
                raw = bytearray()
                more = True
                while more:
                    chunk = await receive()
                    if chunk['type'] == 'http.disconnect':
                        return
                    raw.extend(chunk.get('body', b''))
                    if len(raw) > MAX_REQUEST:
                        await self._send(send, 413, _error(None, -32600, 'Body limit exceeded'))
                        return
                    more = chunk.get('more_body', False)
            status, response = await self._dispatch(raw, deadline)
        except TimeoutError:
            status, response = 408, _error(None, -32092, 'Request deadline exceeded')
        finally:
            if acquired:
                self.active.release()
            self.admitted -= 1
        await self._send(send, status, response)

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'lifespan':
            while True:
                message = await receive()
                if message['type'] == 'lifespan.startup':
                    try:
                        await self.start()
                    except (UpstreamError, ValueError):
                        await self.upstream.session.aclose()
                        await send({'type': 'lifespan.startup.failed', 'message': 'Local node enrollment failed'})
                        return
                    await send({'type': 'lifespan.startup.complete'})
                elif message['type'] == 'lifespan.shutdown':
                    await self.close()
                    await send({'type': 'lifespan.shutdown.complete'})
                    return
        elif scope['type'] == 'http':
            await self._http(scope, receive, send)
        elif scope['type'] == 'websocket':
            await send({'type': 'websocket.close', 'code': 1008})

    async def close(self):
        if self.worker is not None:
            self.worker.cancel()
            await asyncio.gather(self.worker, return_exceptions=True)
        self.metrics['gaps'] += self.queue.qsize()
        await self.upstream.session.aclose()
