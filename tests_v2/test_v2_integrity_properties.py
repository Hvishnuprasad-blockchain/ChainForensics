from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, settings, strategies as st

from cf_v2.canonical import canonical_bytes, parse_json
from cf_v2.flags import HashAlgorithm
from cf_v2.hash_chain import GENESIS, ChainConflict, ChainHead, SQLiteHashChain, verify_chain
from cf_v2.hash_provider import Digest, HashProvider, PayloadType, UnsupportedAlgorithm
from cf_v2.merkle import MerkleTree, verify_proof

PROPERTY = settings(max_examples=100, derandomize=True, deadline=None)
KEYS = st.text(alphabet=st.characters(exclude_categories=("Cs",)), max_size=12)
SCALARS = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False) | KEYS
VALUES = st.recursive(
    SCALARS, lambda children: st.lists(children, max_size=4) | st.dictionaries(KEYS, children, max_size=4),
    max_leaves=20,
)
SEQUENCES = st.lists(VALUES, min_size=2, max_size=8)


@pytest.fixture(scope="module", params=tuple(HashAlgorithm), ids=str)
def provider(request):
    try:
        return HashProvider(request.param)
    except UnsupportedAlgorithm as error:
        if request.param == HashAlgorithm.SHA512_256:
            pytest.skip(str(error))
        raise


@PROPERTY
@given(st.dictionaries(KEYS, VALUES, max_size=10))
def test_canonical_serialization_is_deterministic(evidence):
    encoded = canonical_bytes(evidence)
    assert canonical_bytes(dict(reversed(tuple(evidence.items())))) == encoded
    assert canonical_bytes(parse_json(encoded)) == encoded


@PROPERTY
@given(st.text(alphabet="abcdefghijklmnop", min_size=1, max_size=80), st.data())
def test_single_byte_tampering_fails(provider, evidence, data):
    original = canonical_bytes(evidence)
    trusted, _ = provider.evidence(evidence)
    index = data.draw(st.integers(min_value=1, max_value=len(original) - 2))
    changed = bytearray(original)
    changed[index] ^= 1
    assert provider.matches(original, PayloadType.EVIDENCE, trusted)
    assert parse_json(bytes(changed)) != evidence
    assert not provider.matches(bytes(changed), PayloadType.EVIDENCE, trusted)


@PROPERTY
@given(SEQUENCES, st.data())
def test_chain_detects_edit_deletion_insertion_and_reordering(provider, evidence, data):
    index = data.draw(st.integers(min_value=0, max_value=len(evidence) - 1))
    with TemporaryDirectory() as directory:
        store = SQLiteHashChain(Path(directory) / "chain.db", provider)
        store.initialize()
        head = GENESIS
        records = []
        for position, item in enumerate(evidence):
            record = store.append({"id": position, "data": item}, expected_head=head)
            head = ChainHead(record.position, record.digest)
            records.append(record)
        changed = replace(records[index], evidence=canonical_bytes({"id": -1}))
        assert verify_chain(records, head, provider)
        assert not verify_chain(records[:index] + [changed] + records[index + 1:], head, provider)
        assert not verify_chain(records[:index] + records[index + 1:], head, provider)
        assert not verify_chain(records[:-1], head, provider)
        assert not verify_chain(records[:index] + [changed] + records[index:], head, provider)
        assert not verify_chain([records[1], records[0], *records[2:]], head, provider)
        wrong_digest = ("1" if head.digest.hex.startswith("0") else "0") + head.digest.hex[1:]
        wrong_head = ChainHead(head.position, Digest(provider.algorithm, wrong_digest))
        with pytest.raises(ChainConflict):
            store.append({"id": "stale"}, expected_head=wrong_head)
        assert not verify_chain([records[0], replace(records[1], prev_hash=wrong_head.digest), *records[2:]],
                                head, provider)
        assert store.verify(head)


@PROPERTY
@given(SEQUENCES, st.data())
def test_merkle_rejects_wrong_leaf_and_internal_node(provider, evidence, data):
    leaves = [canonical_bytes({"id": index, "data": item}) for index, item in enumerate(evidence)]
    index = data.draw(st.integers(min_value=0, max_value=len(leaves) - 1))
    tree = MerkleTree(leaves, provider)
    context = {
        "provider": provider,
        "expected_root": tree.root,
        "expected_index": index,
        "expected_leaf_count": len(leaves),
    }
    proof = tree.proof(index)
    assert verify_proof(leaves[index], proof, **context)
    assert not verify_proof(leaves[(index + 1) % len(leaves)], proof, **context)
    child_preimage = b"".join(provider.digest(leaf, PayloadType.MERKLE_LEAF).to_bytes() for leaf in leaves[:2])
    internal = provider.digest(child_preimage, PayloadType.MERKLE_NODE)
    assert provider.digest(child_preimage, PayloadType.MERKLE_LEAF) != internal
    assert not verify_proof(child_preimage, proof, **context)
    assert not verify_proof(internal.to_bytes(), proof, **context)
