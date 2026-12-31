"""Bounded decoding of the two monitored Ethereum submission methods."""

import re
from dataclasses import dataclass

import rlp
from eth_account import Account
from eth_account._utils.legacy_transactions import Transaction as LegacyTransaction
from eth_account.typed_transactions import TypedTransaction
from eth_keys.constants import SECPK1_N
from hexbytes import HexBytes

MAX_CALLDATA = 16 * 1024
MAX_RAW = 64 * 1024
SEND_METHODS = frozenset({'eth_sendTransaction', 'eth_sendRawTransaction'})
HEX = re.compile(r'[0-9a-fA-F]*', re.ASCII)


class DecodeError(ValueError):
    def __init__(self, status='malformed', reason='DECODE_MALFORMED'):
        self.status = status
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class Submission:
    signing_boundary: str
    sender: str
    target: str | None
    value: int
    calldata: bytes
    tx_type: int


def binary(value, maximum):
    if (type(value) is not str or not value.startswith('0x') or len(value) % 2
            or len(value) > 2 + 2 * maximum or HEX.fullmatch(value[2:]) is None):
        raise DecodeError()
    return bytes.fromhex(value[2:])


def fixed_hex(value, size):
    data = binary(value, size)
    if len(data) != size:
        raise DecodeError()
    return '0x' + data.hex()


def quantity(value):
    if type(value) is not str or re.fullmatch(r'0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})', value) is None:
        raise DecodeError()
    return int(value, 16)


def _unsupported(reason='UNSUPPORTED_FORMAT'):
    return DecodeError('unsupported', reason)


def _access_list(entries):
    if type(entries) is not list:
        raise DecodeError()
    for item in entries:
        if type(item) is not dict or item.keys() != {'address', 'storageKeys'} or type(item['storageKeys']) is not list:
            raise DecodeError()
        fixed_hex(item['address'], 20)
        for key in item['storageKeys']:
            fixed_hex(key, 32)


def _managed(tx, chain_id):
    if type(tx) is not dict:
        raise DecodeError()
    fields = {'from', 'to', 'value', 'data', 'input', 'chainId', 'type', 'nonce', 'gas',
              'gasPrice', 'maxFeePerGas', 'maxPriorityFeePerGas', 'accessList'}
    if tx.keys() - fields:
        raise _unsupported()
    if 'chainId' in tx and quantity(tx['chainId']) != chain_id:
        raise _unsupported('CHAIN_SCOPE_MISMATCH')
    sender = fixed_hex(tx.get('from'), 20)
    target = fixed_hex(tx['to'], 20) if tx.get('to') is not None else None
    calldata = binary(tx.get('data', tx.get('input', '0x')), MAX_CALLDATA)
    if 'input' in tx and binary(tx['input'], MAX_CALLDATA) != calldata:
        raise DecodeError('ambiguous', 'DECODE_AMBIGUOUS')
    fee_fields = {'maxFeePerGas', 'maxPriorityFeePerGas'} & tx.keys()
    inferred = 2 if fee_fields else int('accessList' in tx)
    tx_type = quantity(tx['type']) if 'type' in tx else inferred
    if tx_type not in (0, 1, 2):
        raise _unsupported()
    if (tx_type < inferred or (tx_type == 2 and 'gasPrice' in tx)
            or (fee_fields and 'gasPrice' in tx)):
        raise DecodeError('ambiguous', 'DECODE_AMBIGUOUS')
    for field in ('value', 'nonce', 'gas', 'gasPrice', 'maxFeePerGas', 'maxPriorityFeePerGas'):
        if field in tx:
            quantity(tx[field])
    if 'accessList' in tx:
        _access_list(tx['accessList'])
    return Submission('before_node_signing', sender, target, quantity(tx.get('value', '0x0')), calldata, tx_type)


def _raw(value, chain_id):
    raw = binary(value, MAX_RAW)
    if not raw:
        raise DecodeError()
    try:
        if raw[0] >= 0xc0:
            tx_type = 0
            tx = LegacyTransaction.from_bytes(raw)
            fields = tx.as_dict()
            encoding = rlp.encode(tx)
            if fields['v'] in (27, 28):
                raise _unsupported('RAW_CHAIN_UNBOUND')
            if fields['v'] < 35:
                raise DecodeError()
            observed_chain = (fields['v'] - 35) // 2
        elif raw[0] in (1, 2):
            tx_type = raw[0]
            tx = TypedTransaction.from_bytes(HexBytes(raw))
            fields = tx.as_dict()
            encoding = tx.encode()
            if fields['v'] not in (0, 1):
                raise DecodeError()
            observed_chain = fields['chainId']
        else:
            raise _unsupported() if raw[0] < 0x80 else DecodeError()
        if observed_chain != chain_id:
            raise _unsupported('CHAIN_SCOPE_MISMATCH')
        if (encoding != raw or not 0 < fields['r'] < SECPK1_N
                or not 0 < fields['s'] <= SECPK1_N // 2 or len(fields['data']) > MAX_CALLDATA
                or len(fields['to']) not in (0, 20)
                or any(fields.get(key, 0) >= 2**256 for key in (
                    'value', 'nonce', 'gas', 'gasPrice', 'maxFeePerGas', 'maxPriorityFeePerGas'))):
            raise DecodeError()
        sender = Account.recover_transaction(raw).lower()
    except DecodeError:
        raise
    except Exception:
        # Library exceptions can contain the signed payload; keep the public result constant.
        raise DecodeError() from None
    target = '0x' + bytes(fields['to']).hex() if fields['to'] else None
    return Submission('after_signing_before_submission', sender, target, fields['value'], bytes(fields['data']), tx_type)


def decode_submission(method, params, chain_id):
    if type(params) is not list or len(params) != 1:
        raise DecodeError()
    if method == 'eth_sendTransaction':
        result = _managed(params[0], chain_id)
    elif method == 'eth_sendRawTransaction':
        result = _raw(params[0], chain_id)
    else:
        raise ValueError('Unexpected submission method')
    if result.target is None:
        raise _unsupported('UNSUPPORTED_INTERACTION')
    return result
