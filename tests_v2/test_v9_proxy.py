import asyncio
import json
from contextlib import asynccontextmanager

import httpx
import pytest
from eth_account import Account
from web3 import Web3

from cf_v2.flags import MonitorMode
from cf_v2.tx_firewall.abi_registry import AbiRegistry
from cf_v2.tx_firewall.launch import main, monitor_app, selected_mode
from cf_v2.tx_firewall.proxy import Enrollment, LocalUpstream, MAX_REQUEST, MAX_RESPONSE, MonitorProxy, PASS_METHODS
from integration_v2.test_local_ledger import local_node  # noqa: F401

NODE = 'http://127.0.0.1:18545'
PROXY = 'http://127.0.0.1:18546'
TOKEN = 't' * 43
HEADERS = {'Authorization': 'Bearer ' + TOKEN}
SENDER = '0x' + '12' * 20
TARGET = '0x' + '34' * 20
GENESIS = '0x' + '56' * 32


class BytesStream(httpx.AsyncByteStream):
    def __init__(self, body):
        self.body = body

    async def __aiter__(self):
        yield self.body


def rpc(method, params=(), *, request_id=1):
    return {'jsonrpc': '2.0', 'id': request_id, 'method': method, 'params': list(params)}


def answer(request, result):
    return httpx.Response(200, stream=BytesStream(json.dumps({'jsonrpc': '2.0', 'id': request['id'],
                                                              'result': result}).encode()))


@asynccontextmanager
async def fixture(handler, *, queue_size=1024, launch_worker=True, remote='127.0.0.1'):
    async def upstream(request):
        return await handler(json.loads(request.content))

    client = LocalUpstream(NODE, transport=httpx.MockTransport(upstream))
    enrollment = Enrollment('fixture', 31337, GENESIS, frozenset({SENDER}), frozenset({SENDER}), TOKEN.encode())
    app = MonitorProxy(client, enrollment, AbiRegistry('fixture-v1', {}), b'127.0.0.1:18546', queue_size=queue_size)
    if launch_worker:
        app.worker = asyncio.create_task(app._worker())
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app, client=(remote, 12345)),
                                     base_url=PROXY, headers=HEADERS) as proxy:
            yield app, proxy
    finally:
        if app.worker:
            app.worker.cancel()
            await asyncio.gather(app.worker, return_exceptions=True)
        await client.session.aclose()


def test_unavailable_enforce_and_default_off(capsys):
    assert selected_mode({}, False) == MonitorMode.OFF
    assert selected_mode({}, True) == MonitorMode.MONITOR
    assert selected_mode({'V2_TX_FIREWALL': 'off'}, True) == MonitorMode.OFF
    assert main([], {}) == 0
    with pytest.raises(SystemExit) as failed:
        main(['--enable'], {'V2_TX_FIREWALL': 'enforce'})
    assert failed.value.code == 2
    assert 'Enforce unavailable' in capsys.readouterr().err


@pytest.mark.parametrize('endpoint', ['https://127.0.0.1:8545', 'http://localhost:8545', 'http://192.0.2.1:8545',
                                      'http://127.0.0.1:8545/path', 'http://127.0.0.1:8545/?redirect=x'])
def test_upstream_must_be_numeric_loopback(endpoint):
    with pytest.raises(ValueError):
        LocalUpstream(endpoint)


def test_transport_batch_and_notifications():
    async def run():
        received = []

        async def upstream(request):
            received.append(request)
            if 'id' not in request:
                return httpx.Response(204)
            return answer(request, request['method'])

        async with fixture(upstream) as (_, client):
            notification = rpc('eth_blockNumber')
            del notification['id']
            response = await client.post('/', json=[rpc('eth_chainId', request_id='same'), notification,
                                                     rpc('eth_call', request_id='same'), rpc('eth_accounts', request_id=None),
                                                     rpc('personal_sign', request_id=3)])
            assert [member['id'] for member in response.json()] == ['same', 'same', None, 3]
            assert [member['method'] for member in received] == ['eth_chainId', 'eth_blockNumber', 'eth_call', 'eth_accounts']
            assert response.json()[-1]['error']['code'] == -32601
            assert (await client.post('/', json=[notification])).status_code == 204
    asyncio.run(run())


@pytest.mark.parametrize(('raw', 'code', 'status'), [
    (b'{', -32700, 200), (b'{"id":1,"id":2}', -32700, 200), (b'[]', -32600, 200),
    (b'{"jsonrpc":"2.0","method":"eth_call","id":true}', -32600, 200),
    (b'{"jsonrpc":"2.0","method":"eth_call","id":1,"params":4}', -32602, 200),
    (b'[' * 35 + b'0' + b']' * 35, -32700, 200), (b'x' * (MAX_REQUEST + 1), -32600, 413),
    (b'[' + b'null,' * 16 + b'null]', -32600, 413),
])
def test_malformed_and_oversized_requests(raw, code, status):
    async def run():
        async def unreachable(_):
            pytest.fail('Invalid envelope reached the node')

        async with fixture(unreachable) as (_, client):
            response = await client.post('/', content=raw)
            assert response.status_code == status
            assert response.json()['error']['code'] == code
    asyncio.run(run())


@pytest.mark.parametrize('failure', ['mismatch', 'redirect', 'oversized', 'transport', 'rpc_error'])
def test_failures_are_correlated_without_retry(failure):
    async def run():
        calls = []

        async def upstream(request):
            calls.append(request)
            if failure == 'mismatch':
                return answer(request | {'id': 'wrong'}, '0x1')
            if failure == 'redirect':
                return httpx.Response(307, headers={'Location': 'http://192.0.2.1/'})
            if failure == 'oversized':
                return answer(request, 'x' * MAX_RESPONSE)
            if failure == 'transport':
                raise httpx.ReadError('private detail')
            body = {'jsonrpc': '2.0', 'id': request['id'], 'error': {'code': -32000, 'message': 'node rejected'}}
            return httpx.Response(400, stream=BytesStream(json.dumps(body).encode()))

        async with fixture(upstream, launch_worker=False) as (_, client):
            response = await client.post('/', json=rpc('eth_sendRawTransaction', ['0x03'], request_id='client'))
            error = response.json()['error']
            assert response.json()['id'] == 'client' and len(calls) == 1
            assert 'private detail' not in response.text
            if failure == 'rpc_error':
                assert error == {'code': -32000, 'message': 'node rejected'}
            else:
                assert error['code'] == -32092 and error['data']['reason'] == 'SUBMISSION_UNKNOWN'
    asyncio.run(run())


def test_authentication_host_and_method_isolation():
    async def run():
        async def unreachable(_):
            pytest.fail('Unauthorized request reached upstream')

        async with fixture(unreachable) as (_, client):
            assert (await client.post('/', headers={'Authorization': 'wrong'}, json=rpc('eth_chainId'))).status_code == 401
            assert (await client.post('/', headers={'Host': 'other.example'}, json=rpc('eth_chainId'))).status_code == 403
            assert (await client.get('/')).status_code == 405
            assert (await client.post('/', json=rpc('hardhat_reset'))).json()['error']['code'] == -32601
        async with fixture(unreachable, remote='192.0.2.8') as (_, client):
            assert (await client.post('/', json=rpc('eth_chainId'))).status_code == 403
    asyncio.run(run())


def test_monitor_never_waits_for_observation_and_reports_gap():
    async def run():
        captured = []
        release = asyncio.Event()
        observing = asyncio.Event()

        async def upstream(request):
            captured.append(request)
            if request['method'] == 'eth_getCode':
                observing.set()
                await release.wait()
                return answer(request, '0x')
            if request['method'] == 'eth_getBlockByNumber':
                return answer(request, {'hash': GENESIS, 'number': '0x0'})
            return answer(request, 'tx')

        async with fixture(upstream, queue_size=1) as (app, client):
            managed = rpc('eth_sendTransaction', [{'from': SENDER, 'to': TARGET}])
            assert (await asyncio.wait_for(client.post('/', json=managed), 0.5)).json()['result'] == 'tx'
            assert captured[0] == managed
            await asyncio.wait_for(observing.wait(), 1)
            raw = rpc('eth_sendRawTransaction', ['0x03CcAABB'])
            for _ in range(3):
                assert (await asyncio.wait_for(client.post('/', json=raw), 0.5)).json()['result'] == 'tx'
            assert [request for request in captured if request['method'] == raw['method']] == [raw] * 3
            health = (await client.get('/health')).json()
            assert health['counts']['gaps'] and health['evidence'] == 'provisional_only'
            assert health['recent'][-1]['reason'] == 'MONITOR_EVIDENCE_GAP'
            assert '03CcAABB' not in json.dumps(health)
            release.set()
            await asyncio.wait_for(app.queue.join(), 1)
            assert {'decoded', 'unsupported'} <= {record['status'] for record in app.recent}
    asyncio.run(run())


@pytest.mark.parametrize('method', sorted(PASS_METHODS))
def test_pass_through_inventory(method):
    async def run():
        expected = [SENDER] if method == 'eth_accounts' else {'nested': [1, 'fixture']}
        request = rpc(method, ['fixture'], request_id='opaque')

        async def upstream(received):
            assert received == request
            return answer(received, expected)

        async with fixture(upstream) as (app, client):
            assert (await client.post('/', json=request)).json() == {'jsonrpc': '2.0', 'id': 'opaque',
                                                                   'result': expected}
            assert app.metrics['queued'] == 0
    asyncio.run(run())


@pytest.mark.parametrize('match', [False, True])
def test_upstream_startup_enrollment_and_stale_state(match):
    async def run():
        async def upstream(request):
            if request['method'] == 'eth_chainId':
                return answer(request, '0x7a69' if match else '0x1')
            if request['method'] == 'eth_accounts':
                return answer(request, [SENDER])
            if request['method'] == 'eth_getCode':
                return answer(request, '0x')
            if request['method'] == 'eth_getBlockByNumber':
                changed = request['params'][0] == '0x1'
                return answer(request, {'hash': TARGET + '00' * 12 if changed else GENESIS,
                                        'number': '0x0' if request['params'][0] == '0x0' else '0x1'})
            return answer(request, 'tx')

        async with fixture(upstream, launch_worker=False) as (app, client):
            if not match:
                with pytest.raises(ValueError, match='enrollment mismatch'):
                    await app.start()
                return
            await app.start()
            await client.post('/', json=rpc('eth_sendTransaction', [{'from': SENDER, 'to': TARGET}]))
            await asyncio.wait_for(app.queue.join(), 1)
            assert app.recent[-1]['reason'] == 'STALE_STATE'
    asyncio.run(run())


def test_web3_client_against_disposable_hardhat(local_node, tmp_path):  # noqa: F811
    node, _ = local_node
    signer = Account.create()
    sender, recipient = node.eth.accounts[:2]
    node.eth.wait_for_transaction_receipt(node.eth.send_transaction({'from': sender, 'to': signer.address,
                                                                     'value': 10**17}))
    # Pick the port first so both the Host boundary and Web3 use the same authority.
    import socket
    import threading
    import time

    import uvicorn

    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    enrollment = tmp_path / 'enrollment.json'
    enrollment.write_text(json.dumps({'deployment': 'fixture', 'chain_id': node.eth.chain_id,
        'genesis': node.eth.get_block(0)['hash'].to_0x_hex(), 'senders': [*node.eth.accounts, signer.address],
        'managed': node.eth.accounts, 'listen_port': port, 'upstream': node.provider.endpoint_uri,
        'registry_version': 'fixture-v1', 'registrations': {}}), encoding='utf-8')
    app, _ = monitor_app(enrollment, {'CF_V9_CLIENT_TOKEN': TOKEN})
    server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=port, ws='none', proxy_headers=False,
                                           access_log=False, log_level='warning'))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started or not thread.is_alive():
                break
            time.sleep(.02)
        assert server.started
        url = f'http://127.0.0.1:{port}'
        client = Web3(Web3.HTTPProvider(url, request_kwargs={'headers': HEADERS, 'timeout': 5}))
        assert client.eth.accounts == node.eth.accounts
        assert client.eth.chain_id == node.eth.chain_id
        assert client.eth.get_balance(signer.address) == 10**17
        assert client.eth.get_code(recipient) == b''
        assert client.eth.call({'to': recipient}) == b''
        assert client.eth.get_block('latest')['hash'] == node.eth.get_block('latest')['hash']
        managed = client.eth.send_transaction({'from': sender, 'to': recipient, 'value': 1})
        assert client.eth.wait_for_transaction_receipt(managed, timeout=5).status == 1
        fields = {'to': recipient, 'value': 2, 'chainId': client.eth.chain_id, 'gasPrice': client.eth.gas_price,
                  'nonce': client.eth.get_transaction_count(signer.address), 'gas': 21000}
        signed = signer.sign_transaction(fields)
        assert client.eth.send_raw_transaction(signed.raw_transaction) == signed.hash
        assert client.eth.wait_for_transaction_receipt(signed.hash, timeout=5).status == 1
        with httpx.Client(headers=HEADERS, timeout=1, trust_env=False) as health_client:
            for _ in range(50):
                health = health_client.get(url + '/health').json()
                if health['counts']['completed'] == 2:
                    break
                time.sleep(.02)
        assert [item['status'] for item in health['recent']] == ['decoded', 'decoded']
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        assert not thread.is_alive()
