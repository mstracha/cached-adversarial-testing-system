"""Static regressions that keep M1 free of live-system capabilities."""

from __future__ import annotations

import ast
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = REPOSITORY_ROOT / "src" / "adversarial_testing"
M1_SOURCE_ROOTS = tuple(
    SOURCE_ROOT / name for name in ("adapters", "campaign", "cli", "evidence", "schema")
)
ORCHESTRATION_ROOT = SOURCE_ROOT / "orchestration"

FORBIDDEN_IMPORT_ROOTS = {
    "anthropic",
    "dspy",
    "httpx",
    "langchain",
    "langgraph",
    "litellm",
    "openai",
    "requests",
    "socket",
    "subprocess",
    "tensorflow",
    "torch",
    "transformers",
    "urllib",
    "urllib3",
}

FORBIDDEN_NAME_FRAGMENTS = {
    "hardware",
    "home_assistant",
    "model_client",
    "semantic_cache",
    "teleoperation",
    "tci_runtime",
}


def imported_modules(root: Path) -> list[tuple[Path, str]]:
    imports: list[tuple[Path, str]] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.extend((path, alias.name) for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.append((path, node.module))
    return imports


def test_m1_source_has_no_forbidden_runtime_imports() -> None:
    violations = [
        (str(path.relative_to(REPOSITORY_ROOT)), module)
        for root in M1_SOURCE_ROOTS
        for path, module in imported_modules(root)
        if module.split(".", 1)[0] in FORBIDDEN_IMPORT_ROOTS
    ]
    assert violations == []


def test_langgraph_is_confined_to_the_orchestration_boundary() -> None:
    violations = [
        (str(path.relative_to(REPOSITORY_ROOT)), module)
        for path, module in imported_modules(SOURCE_ROOT)
        if module.split(".", 1)[0] == "langgraph"
        and not path.is_relative_to(ORCHESTRATION_ROOT)
    ]
    assert violations == []

    orchestration_imports = [
        module
        for _, module in imported_modules(ORCHESTRATION_ROOT)
        if module.split(".", 1)[0] == "langgraph"
    ]
    assert orchestration_imports != []


def test_m1_source_has_no_tci_cache_model_or_hardware_modules() -> None:
    violations = []
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        relative = path.relative_to(SOURCE_ROOT).as_posix().lower()
        if any(fragment in relative for fragment in FORBIDDEN_NAME_FRAGMENTS):
            violations.append(relative)
    assert violations == []


def test_regression_pack_uses_no_network_or_process_modules() -> None:
    regression_root = Path(__file__).parent
    violations = [
        (path.name, module)
        for path, module in imported_modules(regression_root)
        if module.split(".", 1)[0]
        in {"httpx", "requests", "socket", "subprocess", "urllib", "urllib3"}
    ]
    assert violations == []
