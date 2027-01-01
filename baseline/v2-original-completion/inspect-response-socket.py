"""Inspect the active HTTP socket options without timing requests."""

import asyncio
import json
import socket
import sys

import httpx
import uvicorn


async def app(scope, receive, send):
    await receive()
    await send({'type': 'http.response.start', 'status': 200, 'headers': [(b'content-length', b'2')]})
    await send({'type': 'http.response.body', 'body': b'{}'})


async def main():
    options = {}
    if '--candidate' in sys.argv:
        from cf_v2.tx_firewall.loopback_http import LoopbackHTTPProtocol
        options['http'] = LoopbackHTTPProtocol
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        server = uvicorn.Server(uvicorn.Config(app, lifespan='off', access_log=False, log_level='warning', **options))
        task = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            async with asyncio.timeout(5):
                while not server.started:
                    await asyncio.sleep(0.005)
                endpoint = f'http://127.0.0.1:{listener.getsockname()[1]}'
                async with httpx.AsyncClient(trust_env=False) as client:
                    response = await client.post(endpoint, json={})
                    assert response.content == b'{}'
                    connection, = server.server_state.connections
                    sock = connection.transport.get_extra_info('socket')
                    delay = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)
                    if options:
                        assert delay == 1
                    print(json.dumps({'protocol': type(connection).__name__,
                                      'transport': type(connection.transport).__name__,
                                      'tcp_nodelay': delay,
                                      'tcp_cork': sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_CORK)}))
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, 5)


asyncio.run(main())
