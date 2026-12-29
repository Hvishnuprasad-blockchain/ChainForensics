"""Source guard for raw SQL arguments in V2 Python code.

The guard accepts static SQL literals and bound parameters, including ORM text
constructs. It follows simple local bindings. Runtime aliases, reflection,
and attributes of application-defined query builders require code review.
"""

import ast
from collections import defaultdict

from tests_v2.integrity import ROOT

SINKS = {"execute", "executemany", "executescript", "text"}


def sql_violations(source):
    nodes = list(ast.walk(ast.parse(source)))
    parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
    bindings = defaultdict(list)

    def scope(node):
        while node in parents and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
            node = parents[node]
        return node

    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    bindings[scope(node), target.id].append((node.lineno, node.value))

    def builds_string(node, visited):
        if isinstance(node, ast.JoinedStr):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return node.func.attr in {"format", "format_map", "join", "replace"}
        if isinstance(node, ast.Name) and node.id not in visited:
            assignments = bindings[scope(node), node.id]
            return any(builds_string(value, visited | {node.id}) for line, value in assignments if line <= node.lineno)
        return False

    offending = []
    for node in nodes:
        if not isinstance(node, ast.Call) or not node.args:
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
        if name in SINKS and builds_string(node.args[0], set()):
            offending.append(node.lineno)
    return sorted(offending)


def test_v2_sql_safety():
    failures = [f"{file.relative_to(ROOT)}:{line}" for file in (ROOT / "cf_v2").rglob("*.py")
                for line in sql_violations(file.read_text(encoding="utf-8"))]
    assert not failures, failures


def test_sql_guard_fixtures():
    assert sql_violations('q = f"SELECT id FROM evidence WHERE id={value}"\ndb.execute(q)') == [2]
    assert sql_violations('db.execute("DELETE FROM evidence WHERE id=" + user)') == [1]
    assert sql_violations('db.execute("SELECT id FROM evidence WHERE id=?", (value,))') == []
    assert sql_violations('session.execute(select(Event).where(Event.id == value))') == []
    assert sql_violations('message = f"Viewed {value}"\nlogger.info(message)') == []
