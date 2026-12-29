import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "safeagent"


def imported_modules(path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield from (f"{node.module}.{alias.name}" for alias in node.names)


def test_only_the_executor_imports_service_adapters():
    importers = {
        path.name
        for path in PACKAGE.rglob("*.py")
        if path.parent.name != "services"
        and any(m.startswith("safeagent.services") for m in imported_modules(path))
    }
    assert importers == {"executor.py"}
