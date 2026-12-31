"""Versioned, runtime-bound registration for the supported token operations."""

from dataclasses import dataclass
from types import MappingProxyType

from eth_abi import decode, encode
from eth_abi.exceptions import DecodingError, EncodingError

from cf_v2.hash_provider import HashProvider
from cf_v2.tx_firewall.decoder import DecodeError, binary, fixed_hex


@dataclass(frozen=True, slots=True)
class Operation:
    name: str
    types: tuple[str, ...]
    roles: tuple[str, ...]


TRANSFER = Operation('transfer', ('address', 'uint256'), ('recipient', 'amount'))
OPERATOR = Operation('setApprovalForAll', ('address', 'bool'), ('operator', 'approved'))
APPROVE = ('address', 'uint256')
TRANSFER_FROM = ('address', 'address', 'uint256')
NFT_ROLES = ('owner', 'recipient', 'token_id')
OPERATIONS = MappingProxyType({
    'erc20': MappingProxyType({
        '095ea7b3': Operation('approve', APPROVE, ('spender', 'amount')),
        '39509351': Operation('increaseAllowance', APPROVE, ('spender', 'increment')),
        'a9059cbb': TRANSFER,
        '23b872dd': Operation('transferFrom', TRANSFER_FROM, ('owner', 'recipient', 'amount')),
    }),
    'erc721': MappingProxyType({
        '095ea7b3': Operation('approve', APPROVE, ('spender', 'token_id')),
        'a22cb465': OPERATOR,
        '23b872dd': Operation('transferFrom', TRANSFER_FROM, NFT_ROLES),
        '42842e0e': Operation('safeTransferFrom', TRANSFER_FROM, NFT_ROLES),
        'b88d4fde': Operation('safeTransferFrom', (*TRANSFER_FROM, 'bytes'), (*NFT_ROLES, 'opaque_data')),
    }),
    'erc1155': MappingProxyType({
        'a22cb465': OPERATOR,
        'f242432a': Operation('safeTransferFrom', (*TRANSFER_FROM, 'uint256', 'bytes'),
                              (*NFT_ROLES, 'amount', 'opaque_data')),
    }),
})


def runtime_digest(code):
    runtime = binary(code, 48 * 1024)
    return HashProvider().evidence({'domain': 'v9.abi.runtime.v1', 'code': runtime.hex()})[0].hex


@dataclass(frozen=True, slots=True)
class Registration:
    standard: str
    runtime_sha512: str


@dataclass(frozen=True, slots=True)
class DecodedCall:
    standard: str
    operation: str
    arguments: tuple
    block_hash: str
    registry_version: str


class AbiRegistry:
    def __init__(self, version, entries):
        if type(version) is not str or not version.isascii() or not 1 <= len(version) <= 64 or not version.isprintable():
            raise ValueError('Invalid ABI registry version')
        registrations = {}
        for address, entry in entries.items():
            canonical = fixed_hex(address, 20)
            if (canonical in registrations or type(entry) is not dict
                    or entry.keys() != {'standard', 'runtime_sha512'} or entry['standard'] not in OPERATIONS):
                raise ValueError('Invalid ABI registration')
            digest = fixed_hex('0x' + entry['runtime_sha512'], 64)[2:]
            registrations[canonical] = Registration(entry['standard'], digest)
        self.version = version
        self.entries = MappingProxyType(registrations)

    def decode(self, tx, code, block_hash):
        # The EVM can execute protocol-defined operations at low addresses with no runtime bytecode.
        if code == '0x' and not tx.calldata and int(tx.target, 16) >= 0x10000:
            return DecodedCall('native', 'transfer', (('recipient', tx.target), ('amount_wei', tx.value)),
                               block_hash, self.version)
        entry = self.entries.get(tx.target)
        if entry is None or code == '0x':
            raise DecodeError('unsupported', 'UNSUPPORTED_INTERACTION')
        if runtime_digest(code) != entry.runtime_sha512:
            raise DecodeError('ambiguous', 'ABI_RUNTIME_MISMATCH')
        operation = OPERATIONS[entry.standard].get(tx.calldata[:4].hex())
        if operation is None:
            raise DecodeError('unsupported', 'UNSUPPORTED_INTERACTION')
        body = tx.calldata[4:]
        try:
            values = decode(operation.types, body, strict=True)
            if encode(operation.types, values) != body:
                raise DecodeError()
        except (DecodingError, EncodingError, ValueError, OverflowError):
            raise DecodeError() from None
        return DecodedCall(entry.standard, operation.name, tuple(zip(operation.roles, values, strict=True)),
                           block_hash, self.version)
