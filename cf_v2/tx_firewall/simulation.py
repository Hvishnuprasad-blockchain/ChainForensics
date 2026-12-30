"""Read-only evidence from a numbered block, bounded independently of forwarding."""

import asyncio
from dataclasses import dataclass
from time import monotonic
from uuid import uuid4

from eth_abi import encode

from cf_v2.tx_firewall.decoder import binary

TIMEOUT_SECONDS = 0.25
ALLOWANCE_SELECTOR = 'dd62ed3e'


@dataclass(frozen=True, slots=True)
class Simulation:
    status: str
    block_hash: str | None
    reason: str | None = None
    method: str = 'eth_call'
    timeout_ms: int = 250
    fidelity: str = 'top_level_at_sampled_state'


async def _call(upstream, payload, block, deadline):
    remaining = min(TIMEOUT_SECONDS, deadline - monotonic())
    if remaining <= 0:
        raise TimeoutError()
    rpc = {'jsonrpc': '2.0', 'id': uuid4().hex, 'method': 'eth_call', 'params': [payload, block]}
    async with asyncio.timeout(remaining):
        return await upstream.exchange(rpc, monotonic() + remaining)


def _revert(error):
    # Geth's execution-reverted code and Hardhat's explicit VM revert response.
    message = error.get('message', '').lower()
    return (error.get('code') == 3 and message.startswith('execution reverted')
            or message.startswith('vm exception while processing transaction: reverted'))


async def simulate(upstream, tx, call, block, deadline):
    if call is None:
        return Simulation('unavailable', None, 'INTERACTION_UNAVAILABLE')
    try:
        reply = await _call(upstream, {'from': tx.sender, 'to': tx.target,
                                      'value': hex(tx.value), 'data': '0x' + tx.calldata.hex()}, block, deadline)
        if 'error' in reply:
            status = 'reverted' if _revert(reply['error']) else 'unavailable'
            return Simulation(status, call.block_hash, None if status == 'reverted' else 'SIMULATION_UNAVAILABLE')
        data = binary(reply['result'], 32)
        if call.standard == 'erc20':
            if data == bytes(32):
                return Simulation('false', call.block_hash)
            valid = data == (1).to_bytes(32, 'big')
        else:
            valid = not data
        if valid:
            return Simulation('success', call.block_hash)
    except (TimeoutError, ValueError, KeyError):
        pass
    return Simulation('unavailable', call.block_hash, 'SIMULATION_UNAVAILABLE')


async def post_increase(upstream, tx, call, block, deadline):
    args = dict(call.arguments)
    payload = '0x' + ALLOWANCE_SELECTOR + encode(('address', 'address'), (tx.sender, args['spender'])).hex()
    try:
        reply = await _call(upstream, {'to': tx.target, 'data': payload}, block, deadline)
        data = binary(reply.get('result'), 32)
    except (TimeoutError, ValueError):
        return None
    if len(data) != 32:
        return None
    amount = int.from_bytes(data, 'big') + args['increment']
    return amount if amount < 2**256 else None
