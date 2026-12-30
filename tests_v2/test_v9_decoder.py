from dataclasses import replace

import pytest
from eth_abi import encode
from eth_account import Account
from eth_utils import function_signature_to_4byte_selector

from cf_v2.tx_firewall.abi_registry import AbiRegistry, runtime_digest
from cf_v2.tx_firewall.decoder import DecodeError, MAX_CALLDATA, decode_submission

CHAIN = 31337
TARGET = '0x' + 'aa' * 20
OTHER = '0x' + 'ab' * 20
BLOCK = '0x' + 'ef' * 32
CODE = '0x6001600055'


@pytest.mark.parametrize('kind', [0, 1, 2])
def test_raw_and_managed_types(kind):
    account = Account.create()
    to = '0x' + '11' * 20
    fields = dict(to=to, value=1, gas=21000, nonce=0, chainId=CHAIN)
    if kind == 2:
        fields.update(type=2, maxFeePerGas=100, maxPriorityFeePerGas=1)
    else:
        fields.update(gasPrice=100)
        if kind == 1:
            fields.update(type=1, accessList=[])
    raw = account.sign_transaction(fields).raw_transaction
    decoded = decode_submission('eth_sendRawTransaction', ['0x' + raw.hex()], CHAIN)
    assert (decoded.sender, decoded.target, decoded.value, decoded.tx_type) == (account.address.lower(), to, 1, kind)
    assert decoded.signing_boundary == 'after_signing_before_submission'
    managed = {key: hex(value) if type(value) is int else value for key, value in fields.items()}
    managed['from'] = account.address
    assert decode_submission('eth_sendTransaction', [managed], CHAIN) == replace(
        decoded, signing_boundary='before_node_signing')
    with pytest.raises(DecodeError, match='CHAIN_SCOPE_MISMATCH'):
        decode_submission('eth_sendRawTransaction', ['0x' + raw.hex()], CHAIN + 1)
    with pytest.raises(DecodeError, match='DECODE_MALFORMED'):
        decode_submission('eth_sendRawTransaction', ['0x' + raw.hex() + '00'], CHAIN)


@pytest.mark.parametrize(('field', 'reason'), [
    ({'data': '0x01', 'input': '0x02'}, 'DECODE_AMBIGUOUS'),
    ({'type': '0x3'}, 'UNSUPPORTED_FORMAT'),
    ({'type': '0x2', 'gasPrice': '0x1'}, 'DECODE_AMBIGUOUS'),
    ({'value': '0x01'}, 'DECODE_MALFORMED'),
    ({'data': '0x' + 'ab' * (MAX_CALLDATA + 1)}, 'DECODE_MALFORMED'),
    ({'chainId': '0x1'}, 'CHAIN_SCOPE_MISMATCH'),
    ({'accessList': [{'address': TARGET, 'storageKeys': ['0x12']}]}, 'DECODE_MALFORMED'),
    ({'to': None}, 'UNSUPPORTED_INTERACTION'),
    ({'authorizationList': []}, 'UNSUPPORTED_FORMAT'),
])
def test_managed_rejections(field, reason):
    with pytest.raises(DecodeError, match=reason):
        decode_submission('eth_sendTransaction', [{'from': OTHER, 'to': TARGET} | field], CHAIN)


@pytest.mark.parametrize(('raw', 'reason'), [
    ('0x03ff', 'UNSUPPORTED_FORMAT'), ('0x04ff', 'UNSUPPORTED_FORMAT'), ('0x', 'DECODE_MALFORMED'),
    ('0x0123', 'DECODE_MALFORMED'), ('0x80', 'DECODE_MALFORMED'), ('0x c0', 'DECODE_MALFORMED'),
])
def test_raw_rejections(raw, reason):
    with pytest.raises(DecodeError, match=reason):
        decode_submission('eth_sendRawTransaction', [raw], CHAIN)


def test_raw_chain_unbound():
    raw = Account.create().sign_transaction(dict(to='0x' + '11' * 20, value=1, gas=21000, nonce=0,
                                                 gasPrice=100)).raw_transaction
    with pytest.raises(DecodeError, match='RAW_CHAIN_UNBOUND'):
        decode_submission('eth_sendRawTransaction', ['0x' + raw.hex()], CHAIN)


@pytest.mark.parametrize(('standard', 'signature', 'values', 'roles'), [
    ('erc20', 'approve(address,uint256)', [OTHER, 2**256-1], ('spender', 'amount')),
    ('erc20', 'increaseAllowance(address,uint256)', [OTHER, 2], ('spender', 'increment')),
    ('erc20', 'transfer(address,uint256)', [OTHER, 2], ('recipient', 'amount')),
    ('erc20', 'transferFrom(address,address,uint256)', [OTHER, TARGET, 2], ('owner', 'recipient', 'amount')),
    ('erc721', 'transferFrom(address,address,uint256)', [OTHER, TARGET, 2], ('owner', 'recipient', 'token_id')),
    ('erc721', 'approve(address,uint256)', [OTHER, 2], ('spender', 'token_id')),
    ('erc721', 'setApprovalForAll(address,bool)', [OTHER, True], ('operator', 'approved')),
    ('erc1155', 'setApprovalForAll(address,bool)', [OTHER, False], ('operator', 'approved')),
    ('erc721', 'safeTransferFrom(address,address,uint256)', [OTHER, TARGET, 2], ('owner', 'recipient', 'token_id')),
    ('erc721', 'safeTransferFrom(address,address,uint256,bytes)', [OTHER, TARGET, 2, b'opaque'],
     ('owner', 'recipient', 'token_id', 'opaque_data')),
    ('erc1155', 'safeTransferFrom(address,address,uint256,uint256,bytes)', [OTHER, TARGET, 2, 3, b'opaque'],
     ('owner', 'recipient', 'token_id', 'amount', 'opaque_data')),
])
def test_registered_selectors(standard, signature, values, roles):
    name, types = signature[:-1].split('(')
    data = function_signature_to_4byte_selector(signature) + encode(types.split(','), values)
    tx = decode_submission('eth_sendTransaction', [{'from': OTHER, 'to': TARGET, 'data': '0x' + data.hex()}], CHAIN)
    registry = AbiRegistry('fixture-v1', {TARGET: {'standard': standard, 'runtime_sha512': runtime_digest(CODE)}})
    result = registry.decode(tx, CODE, BLOCK)
    assert (result.operation, result.block_hash, result.registry_version) == (name, BLOCK, 'fixture-v1')
    assert result.arguments == tuple(zip(roles, values, strict=True))
    with pytest.raises(DecodeError, match='DECODE_MALFORMED'):
        registry.decode(replace(tx, calldata=data + b'\x00'), CODE, BLOCK)
    with pytest.raises(DecodeError, match='ABI_RUNTIME_MISMATCH'):
        registry.decode(tx, '0x1234', BLOCK)
    with pytest.raises(DecodeError, match='UNSUPPORTED_INTERACTION'):
        registry.decode(replace(tx, target=OTHER), CODE, BLOCK)


def test_native_and_unsupported_interactions():
    tx = decode_submission('eth_sendTransaction', [{'from': OTHER, 'to': TARGET, 'value': '0x2'}], CHAIN)
    registry = AbiRegistry('fixture-v1', {})
    assert registry.decode(tx, '0x', BLOCK).arguments == (('recipient', TARGET), ('amount_wei', 2))
    with pytest.raises(DecodeError, match='UNSUPPORTED_INTERACTION'):
        registry.decode(replace(tx, calldata=b'\x00'), '0x', BLOCK)
    with pytest.raises(DecodeError, match='UNSUPPORTED_INTERACTION'):
        registry.decode(replace(tx, target='0x' + '00' * 19 + '01'), '0x', BLOCK)
