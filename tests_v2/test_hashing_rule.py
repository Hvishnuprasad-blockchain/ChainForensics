import ast

from tests_v2.integrity import ROOT


HASH_MODULES = ("hashlib", "_hashlib", "Crypto.Hash", "Cryptodome.Hash", "eth_hash")
HASH_ATTRIBUTES = {"keccak", "sha3", "solidityKeccak", "solidity_keccak", "soliditySha3"}


def _module_hashes(name: str) -> bool:
    return any(name == module or name.startswith(module + ".") for module in HASH_MODULES)


def _violations(source: str) -> list[int]:
    result = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import) and any(_module_hashes(alias.name) for alias in node.names):
            result.append(node.lineno)
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if (
                _module_hashes(module)
                or any(_module_hashes(f"{module}.{alias.name}") for alias in node.names)
                or module.split(".")[0] in {"web3", "eth_utils", "hmac"}
                and any(alias.name in HASH_ATTRIBUTES | {"digest", "new", "HMAC", "*"} for alias in node.names)
            ):
                result.append(node.lineno)
        if isinstance(node, ast.Attribute) and node.attr in HASH_ATTRIBUTES:
            result.append(node.lineno)
    return result


def test_v2_hashing_rule():
    package = ROOT / "cf_v2"
    provider = package / "hash_provider.py"
    assert provider.is_file()
    violations = [
        f"{path.relative_to(ROOT)}:{line}"
        for path in sorted(package.rglob("*.py"))
        if path != provider
        for line in _violations(path.read_text(encoding="utf-8"))
    ]
    assert not violations, "\n".join(violations)


def test_hashing_rule_detects_aliased_and_attribute_calls():
    assert _violations(
        "import hashlib as h\nfrom Crypto import Hash as c\n"
        "from eth_utils.crypto import keccak as k\nWeb3.solidity_keccak([], [])\n"
    ) == [1, 2, 3, 4]
    assert _violations("from hmac import compare_digest\nfrom cf_v2.hash_provider import HashProvider") == []
