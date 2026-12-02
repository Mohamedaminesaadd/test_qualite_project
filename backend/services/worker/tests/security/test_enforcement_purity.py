"""The LLM can never control or override enforcement: static guarantees about the code."""

from __future__ import annotations

import ast
from pathlib import Path

import aisec_worker
from aisec_worker.config import Settings

SRC = Path(aisec_worker.__file__).resolve().parent
ENFORCEMENT = SRC / "enforcement"
LLM_LIBRARIES = {"crewai", "crewai_tools", "openai", "litellm", "ollama", "langchain", "anthropic"}
FORBIDDEN_INTERNAL = (
    "aisec_worker.agents",
    "aisec_worker.llm",
    "aisec_worker.crews",
    "aisec_worker.workflow",
    "aisec_worker.observability",
    "aisec_worker.execution",
)


def _imports(path: Path) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def _module_file(name: str) -> Path | None:
    parts = name.split(".")[1:]
    candidate = SRC.joinpath(*parts)
    if candidate.with_suffix(".py").is_file():
        return candidate.with_suffix(".py")
    if (candidate / "__init__.py").is_file():
        return candidate / "__init__.py"
    return None


def test_enforcement_imports_no_llm_library() -> None:
    for path in ENFORCEMENT.glob("*.py"):
        roots = {m.split(".")[0] for m in _imports(path)}
        assert not roots & LLM_LIBRARIES, f"{path.name} imports an LLM library"


def test_enforcement_does_not_depend_on_agent_llm_or_workflow_code_even_transitively() -> None:
    seen: set[str] = set()
    pending = [f"aisec_worker.enforcement.{p.stem}" for p in ENFORCEMENT.glob("*.py")]
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        assert not name.startswith(FORBIDDEN_INTERNAL), f"enforcement reaches {name}"
        path = _module_file(name)
        if path is None:
            continue
        for module in _imports(path):
            if module.startswith("aisec_worker"):
                pending.append(module)
    assert "aisec_worker.catalogue.catalogue" in seen  # the walk really ran


def test_no_agent_or_tool_can_reach_enforcement_objects() -> None:
    for path in (SRC / "agents").rglob("*.py"):
        assert not any(m.startswith("aisec_worker.enforcement") for m in _imports(path)), (
            f"{path.relative_to(SRC)} imports enforcement"
        )


def test_enforcement_classes_are_not_agent_tools() -> None:
    for path in ENFORCEMENT.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                bases = {ast.unparse(b) for b in node.bases}
                assert not bases & {"BaseTool", "ScanBoundTool", "ContextTool"}, node.name


def test_only_the_controlled_executor_opens_network_connections() -> None:
    for path in ENFORCEMENT.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "httpx.Client(" in text or "httpx.stream(" in text:
            assert path.name == "executor.py"
    executor = (ENFORCEMENT / "executor.py").read_text(encoding="utf-8")
    assert "follow_redirects=False" in executor and "trust_env=False" in executor


def test_dangerous_defaults_are_off() -> None:
    fields = Settings.model_fields
    assert fields["lab_execution_enabled"].default is False
    assert fields["credential_vault_key"].default is None
