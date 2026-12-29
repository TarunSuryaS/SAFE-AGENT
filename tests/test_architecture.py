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


def test_the_unprotected_runner_cannot_reach_the_gateway_or_the_database():
    path = PACKAGE.parent / "redteam" / "unprotected.py"
    forbidden = ("gateway", "executor", "store", "approval", "audit")
    assert not [m for m in imported_modules(path) if any(f"safeagent.{n}" in m for n in forbidden)]


def test_agent_and_detector_cannot_reach_execution():
    allowed = (
        "safeagent.schemas", "safeagent.permissions.instruction_part", "safeagent.agent",
        "safeagent.arguments",  # pure validation, used to check model replies
    )
    files = [*PACKAGE.joinpath("agent").rglob("*.py"), PACKAGE / "detector.py"]
    for path in files:
        internal = [m for m in imported_modules(path) if m.startswith("safeagent")]
        assert all(m.startswith(allowed) for m in internal), (path.name, internal)
