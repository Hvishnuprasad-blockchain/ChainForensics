"""Check imports and requires in frozen Python, JS, TS, and Solidity sources."""

import ast
import re
from collections.abc import Iterable
from pathlib import Path

V2_NAMES = frozenset({"cf_v2", "contracts_v2", "tests_v2", "docs_v2", "scripts_v2"})
SOURCE_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sol"})
SCRIPT_TOKEN = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|"
    r"`(?:\\.|[^`\\])*`|[\w$]+|[^\s]"
)


def _python_imports(source: str, filename: str) -> Iterable[str]:
    nodes = list(ast.walk(ast.parse(source, filename=filename)))
    dynamic_names = {"__import__", "import_module"}
    for node in nodes:
        if isinstance(node, ast.ImportFrom) and node.module in {"importlib", "builtins"}:
            dynamic_names.update(alias.asname for alias in node.names
                                 if alias.name in dynamic_names and alias.asname)
    for node in nodes:
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module is None:
                yield from (alias.name for alias in node.names)
            else:
                yield node.module
        elif isinstance(node, ast.Call) and node.args:
            function = node.func
            name = function.id if isinstance(function, ast.Name) else getattr(function, "attr", None)
            arg = node.args[0]
            if name in dynamic_names and isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                yield arg.value


def _script_imports(source: str) -> Iterable[str]:
    tokens = [token for token in SCRIPT_TOKEN.findall(source) if not token.startswith(("//", "/*"))]
    for index, token in enumerate(tokens):
        if token[:1] in {"'", '"', "`"} and index > 0:
            previous = tokens[index - 1]
            if previous in {"from", "import"} or (
                previous == "(" and index > 1 and tokens[index - 2] in {"require", "import"}
            ):
                yield token[1:-1]


def check_import_boundary(root: Path, files: Iterable[str]) -> None:
    for name in files:
        path = root / name
        if path.suffix == ".py":
            imports = _python_imports(path.read_text(encoding="utf-8-sig"), name)
        elif path.suffix in SOURCE_SUFFIXES:
            imports = _script_imports(path.read_text(encoding="utf-8-sig"))
        else:
            continue
        for target in imports:
            if V2_NAMES.intersection(re.split(r"[./\\]+", target)):
                raise AssertionError(f"Frozen v1 imports v2: {name} -> {target}")
