"""Redacted transaction witnesses and read-only canonical dispatch recovery."""

from cf_v2.flags import HashAlgorithm
from cf_v2.hash_provider import HashProvider
from cf_v2.tx_firewall.anchor import CONFIRMATIONS
from cf_v2.tx_firewall.approval import ApprovalError
from cf_v2.tx_firewall.decoder import MAX_CALLDATA, MAX_RAW, binary, fixed_hex, quantity


def managed_fields(tx):
    fields = {'from': fixed_hex(tx['from'], 20), 'to': fixed_hex(tx['to'], 20),
              'value': hex(quantity(tx.get('value', '0x0'))), 'nonce': hex(quantity(tx['nonce'])),
              'data': binary(tx.get('input', tx.get('data', '0x')), MAX_CALLDATA).hex()}
    for key in ('type', 'chainId', 'gas', 'gasPrice', 'maxFeePerGas', 'maxPriorityFeePerGas'):
        if tx.get(key) is not None:
            fields[key] = hex(quantity(tx[key]))
    if tx.get('accessList') is not None:
        fields['accessList'] = [{'address': fixed_hex(item['address'], 20),
                                 'storageKeys': [fixed_hex(key, 32) for key in item['storageKeys']]}
                                for item in tx['accessList']]
    return fields


def raw_witness(params):
    raw = binary(params[0], MAX_RAW)
    # Ethereum transaction IDs use the protocol digest of the unmodified signed envelope.
    return {'hash': '0x' + HashProvider._raw_digest(raw, HashAlgorithm.KECCAK256).hex()}


async def prepare_managed(upstream, request, deadline, digest):
    params = dict(request['params'][0])
    if 'nonce' not in params:
        params['nonce'] = await upstream.read('eth_getTransactionCount', [params['from'], 'pending'], deadline)
    fields = managed_fields(params)
    witness = {'fields': sorted(fields), 'digest': digest(fields)}
    return request | {'params': [params]}, witness


async def canonical_receipt(upstream, enrollment, witness, transaction, deadline, digest):
    if witness.get('hash', transaction) != transaction:
        raise ApprovalError('DISPATCH_TRANSACTION_MISMATCH')
    chain = await upstream.read('eth_chainId', [], deadline)
    genesis = await upstream.read('eth_getBlockByNumber', ['0x0', False], deadline)
    if quantity(chain) != enrollment.chain_id or fixed_hex(genesis['hash'], 32) != enrollment.genesis:
        raise ApprovalError('DISPATCH_CHAIN_MISMATCH')
    tx = await upstream.read('eth_getTransactionByHash', [transaction], deadline)
    receipt = await upstream.read('eth_getTransactionReceipt', [transaction], deadline)
    if tx is None or receipt is None:
        raise ApprovalError('DISPATCH_NOT_FINAL')
    if 'fields' in witness:
        fields = managed_fields(tx)
        if digest({key: fields.get(key) for key in witness['fields']}) != witness['digest']:
            raise ApprovalError('DISPATCH_TRANSACTION_MISMATCH')
    number = quantity(receipt['blockNumber'])
    block_hash = fixed_hex(receipt['blockHash'], 32)
    status = quantity(receipt['status'])
    if (fixed_hex(tx['hash'], 32) != transaction or fixed_hex(receipt['transactionHash'], 32) != transaction
            or fixed_hex(tx['blockHash'], 32) != block_hash or quantity(tx['blockNumber']) != number
            or number <= int(witness['after_block'], 16) or status not in (0, 1)):
        raise ApprovalError('DISPATCH_TRANSACTION_MISMATCH')
    latest = await upstream.read('eth_blockNumber', [], deadline)
    inclusion = await upstream.read('eth_getBlockByNumber', [hex(number), False], deadline)
    if (inclusion is None or fixed_hex(inclusion['hash'], 32) != block_hash
            or quantity(inclusion['number']) != number or transaction not in inclusion['transactions']
            or quantity(latest) - number + 1 < CONFIRMATIONS):
        raise ApprovalError('DISPATCH_NOT_FINAL')
    return {'hash': transaction, 'block_hash': block_hash, 'block': hex(number), 'status': status}
