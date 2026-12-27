const { strictEqual } = require('node:assert');
const { once } = require('node:events');
const { createServer } = require('node:http');
const { test } = require('node:test');
const { WebSocketProvider } = require('ethers');
const { fetch } = require('undici');
const { WebSocketServer } = require('ws');

test('locked Undici, ws, and ethers communicate over loopback', { timeout: 10_000 }, async (context) => {
    const chainId = '0x7a69';
    const server = createServer((_request, response) => {
        response.writeHead(200, { 'Content-Type': 'application/json' });
        response.end(JSON.stringify({ result: chainId }));
    });
    const sockets = new WebSocketServer({ server });
    sockets.on('connection', (socket) => {
        socket.on('message', (message) => {
            const request = JSON.parse(message.toString());
            strictEqual(request.method, 'eth_chainId');
            socket.send(JSON.stringify({ jsonrpc: '2.0', id: request.id, result: chainId }));
        });
    });
    context.after(() => {
        for (const socket of sockets.clients) socket.terminate();
        sockets.close();
        server.close();
    });

    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const origin = '127.0.0.1:' + server.address().port;
    const response = await fetch('http://' + origin, { signal: AbortSignal.timeout(5_000) });
    strictEqual(response.status, 200);
    strictEqual((await response.json()).result, chainId);

    const provider = new WebSocketProvider('ws://' + origin, 31337, { staticNetwork: true });
    try {
        strictEqual(await provider.send('eth_chainId', []), chainId);
    } finally {
        await provider.destroy();
    }
});
