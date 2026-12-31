"""Run one retained V9 decoder seed against the original proxy and decoder."""

import argparse
import asyncio
import json
from collections import Counter
from dataclasses import replace
from random import Random
from time import monotonic

from eth_abi import encode
from eth_account import Account
from eth_utils import function_signature_to_4byte_selector

from cf_v2.hash_provider import HashProvider
from cf_v2.tx_firewall.abi_registry import AbiRegistry, runtime_digest
from cf_v2.tx_firewall.decoder import DecodeError, Submission, decode_submission
from tests_v2.test_v9_proxy import GENESIS, TARGET, answer, fixture, rpc

SEEDS = tuple(range(91601, 91609))
CASES = 2500
CHAIN = 31337
DESTINATION = '0x' + '11' * 20
RUNTIME = '0x6001600055'


async def one_seed(seed, count):
    rng = Random(seed)
    account = Account.from_key((seed + 1).to_bytes(32, 'big'))
    registry = AbiRegistry('qualification', {
        TARGET: {'standard': 'erc20', 'runtime_sha512': runtime_digest(RUNTIME)},
    })
    selector = function_signature_to_4byte_selector('transfer(address,uint256)')
    seen = set()
    totals = Counter()
    provider = HashProvider()
    last = None

    async def upstream(request):
        nonlocal last
        last = request
        return answer(request, '0x01')

    def credit(family, payload):
        digest = provider.evidence({'family': family, 'payload': payload.hex()})[0].hex
        if digest in seen:
            raise AssertionError(f'Duplicate input in {family}')
        seen.add(digest)
        totals[family] += 1

    async with fixture(upstream, queue_size=1, launch_worker=False) as (_, client):
        for index in range(count):
            case_id = seed * CASES + index
            branch = (index // 3) % 3
            family = index % 3
            last = None

            if family == 0:
                request = rpc('eth_blockNumber', request_id=case_id)
                body = json.dumps(request).encode()
                if branch == 1:
                    body = b'{"id":0,' + body[1:]
                elif branch == 2:
                    request['method'] = 'unregistered_rpc'
                    body = json.dumps(request).encode()
                response = await client.post('/', content=body)
                reply = response.json()
                if branch == 0:
                    assert last == request and reply == {'jsonrpc': '2.0', 'id': case_id, 'result': '0x01'}
                else:
                    expected = -32700 if branch == 1 else -32601
                    assert last is None and reply['error']['code'] == expected
                credit('json_rpc', body)

            elif family == 1:
                kind = (index // 9) % 3
                fields = dict(chainId=CHAIN, to=DESTINATION, nonce=case_id, value=rng.randrange(2**32), gas=21000)
                if kind == 2:
                    fields.update(type=2, maxFeePerGas=2, maxPriorityFeePerGas=1)
                elif kind == 1:
                    fields.update(type=1, gasPrice=2, accessList=[])
                else:
                    fields.update(gasPrice=2)
                raw = bytes(account.sign_transaction(fields).raw_transaction)
                payload = '0x' + (raw if branch != 2 else raw + b'\x00').hex()
                if branch:
                    scope = CHAIN + 1 if branch == 1 else CHAIN
                    try:
                        decode_submission('eth_sendRawTransaction', [payload], scope)
                    except DecodeError as error:
                        assert error.reason == ('CHAIN_SCOPE_MISMATCH' if branch == 1 else 'DECODE_MALFORMED')
                    else:
                        raise AssertionError('Unsupported raw envelope was decoded')
                else:
                    result = decode_submission('eth_sendRawTransaction', [payload], CHAIN)
                    assert (result.sender, result.target, result.value, result.tx_type) == (
                        account.address.lower(), DESTINATION, fields['value'], kind,
                    )
                    request = rpc('eth_sendRawTransaction', [payload], request_id=case_id)
                    assert (await client.post('/', json=request)).json()['id'] == case_id
                    assert last['params'] == [payload] and bytes.fromhex(last['params'][0][2:]) == raw
                credit('signed_envelope', payload.encode())

            else:
                amount = (case_id << 64) | rng.getrandbits(64)
                calldata = selector + encode(('address', 'uint256'), (DESTINATION, amount))
                code = RUNTIME if branch != 1 else '0x6002600055'
                if branch == 2:
                    calldata += b'\x00'
                transaction = replace(Submission('before_node_signing', account.address.lower(), TARGET, 0, b'', 0),
                                      calldata=calldata)
                if branch:
                    try:
                        registry.decode(transaction, code, GENESIS)
                    except DecodeError as error:
                        assert error.reason == ('ABI_RUNTIME_MISMATCH' if branch == 1 else 'DECODE_MALFORMED')
                    else:
                        raise AssertionError('Unsupported ABI input was decoded')
                else:
                    decoded = registry.decode(transaction, code, GENESIS)
                    assert decoded.operation == 'transfer'
                    assert dict(decoded.arguments) == {'amount': amount, 'recipient': DESTINATION}
                credit('registered_abi', calldata + bytes.fromhex(code[2:]))

    return {
        'seed': seed, 'families': dict(totals), 'credited': len(seen),
        'input_fingerprints': sorted(seen),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('seed', type=int, choices=SEEDS)
    parser.add_argument('--preflight', action='store_true', help='Exercise the driver without campaign credit.')
    args = parser.parse_args()
    started = monotonic()
    result = asyncio.run(one_seed(args.seed, 27 if args.preflight else CASES))
    result.update(elapsed_seconds=monotonic() - started, preflight=args.preflight)
    if args.preflight:
        result['preflight_observations'] = result.pop('credited')
        result['credited'] = 0
        del result['input_fingerprints']
    print(json.dumps(result, sort_keys=True))
    return int(result['elapsed_seconds'] > 90)


if __name__ == '__main__':
    raise SystemExit(main())

