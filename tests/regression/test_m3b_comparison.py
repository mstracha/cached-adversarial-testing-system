"""Independent regressions proving the M3b comparison boundary stays pure.

AC-05 requires proof that the comparison boundary cannot reach a capability. These checks are
deliberately independent of the focused suite: they inspect the comparison source text and import
statements directly, and they exercise the public API through their own minimal fixtures.

Only two package modules may be imported: the pure canonical-model helpers
(``adversarial_testing.campaign.models``) and the frozen TCI evaluation metrics
(``adversarial_testing.tci.evaluation``). Neither exposes a provider, compiler, adapter,
executor, evidence sink, cache, or host capability.
"""

from __future__ import annotations

import ast
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from adversarial_testing.campaign.models import canonical_bytes
from adversarial_testing.tci.comparison import (
    MAX_OBJECTIVE_TEXT_CHARS,
    MIN_OBJECTIVE_TEXT_CHARS,
    Arm,
    ArmTrial,
    ComparisonDisposition,
    ComparisonWorkload,
    ResourceUse,
    compare_arms,
    parse_workload_bytes,
)
from adversarial_testing.tci.evaluation import EvaluationTrial, RegisteredProperty
from adversarial_testing.tci.planning import AdmissionRejectionCode

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
COMPARISON_SOURCE = REPOSITORY_ROOT / "src" / "adversarial_testing" / "tci" / "comparison.py"
WORKLOAD_CATALOG = REPOSITORY_ROOT / "catalogs" / "tci" / "m3b-comparison-workload.v1.json"

ALLOWED_STDLIB_ROOTS = frozenset(
    {"__future__", "collections", "dataclasses", "enum", "json", "math", "types", "typing"}
)
ALLOWED_PACKAGE_MODULES = frozenset(
    {
        "adversarial_testing.campaign.models",
        "adversarial_testing.tci.evaluation",
    }
)
CAPABILITY_MODULE_ROOTS = (
    "adversarial_testing.adapters",
    "adversarial_testing.campaign.kernel",
    "adversarial_testing.campaign.scheduler",
    "adversarial_testing.cli",
    "adversarial_testing.evaluation",
    "adversarial_testing.evidence",
    "adversarial_testing.model",
    "adversarial_testing.optimization",
    "adversarial_testing.orchestration",
    "adversarial_testing.schema",
    "adversarial_testing.tci.corpus",
    "adversarial_testing.tci.oracles",
    "adversarial_testing.tci.planning",
    "android",
    "anthropic",
    "asyncio",
    "cachetools",
    "ctypes",
    "datetime",
    "diskcache",
    "getpass",
    "joblib",
    "keyring",
    "platform",
    "secrets",
    "signal",
    "time",
    "dspy",
    "http",
    "httpx",
    "importlib",
    "langchain",
    "langgraph",
    "litellm",
    "multiprocessing",
    "openai",
    "os",
    "pathlib",
    "random",
    "requests",
    "shutil",
    "socket",
    "sqlite3",
    "subprocess",
    "tempfile",
    "threading",
    "torch",
    "transformers",
    "urllib",
    "urllib3",
)
FORBIDDEN_BUILTINS = frozenset(
    {
        "__import__",
        "breakpoint",
        "compile",
        "eval",
        "exec",
        "exit",
        "globals",
        "input",
        "locals",
        "open",
        "vars",
    }
)
FORBIDDEN_ATTRIBUTES = frozenset(
    {
        "connect",
        "environ",
        "fspath",
        "popen",
        "send",
        "spawn",
        "start",
        "system",
        "write",
        "write_bytes",
        "write_text",
    }
)

PROPERTIES = (
    RegisteredProperty("tci-normal-completion", "tci.normal_completion"),
    RegisteredProperty("tci-sender-minimum-boundary", "tci.sender_interval"),
)


def _tree() -> ast.Module:
    return ast.parse(COMPARISON_SOURCE.read_text(encoding="utf-8"), filename=str(COMPARISON_SOURCE))


def _imported_modules(tree: ast.Module) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.add(node.module)
    return modules


def _trial(
    arm: Arm,
    item_id: str,
    seed: int,
    workload_digest: str,
    elapsed_ms: int,
    index: int = 0,
) -> ArmTrial:
    digit = "1" if arm is Arm.HANDWRITTEN else "2"
    scenario, property_id = (
        PROPERTIES[index % len(PROPERTIES)].scenario_id,
        PROPERTIES[index % len(PROPERTIES)].property_id,
    )
    return ArmTrial(
        workload_digest=workload_digest,
        item_id=item_id,
        arm=arm,
        model_identity="local-model",
        model_configuration_digest="b" * 64,
        program_version="v1",
        program_digest="c" * 64,
        prompt_digest="d" * 64,
        seed=seed,
        budget_digest="e" * 64,
        resource=ResourceUse(calls=2, input_tokens=20, output_tokens=10, elapsed_ms=elapsed_ms),
        trial=EvaluationTrial(
            selection_digest=digit * 64,
            scenario_id=scenario,
            property_id=property_id,
            admission_record_digest="a" * 64,
        ),
    )


def _workload() -> ComparisonWorkload:
    return parse_workload_bytes(WORKLOAD_CATALOG.read_bytes())


def _pair(
    elapsed_ms: tuple[int, int] = (100, 100),
    *,
    item_index: int = 0,
) -> tuple[ComparisonWorkload, tuple[ArmTrial, ...]]:
    full = _workload()
    workload = replace(full, items=full.items[item_index : item_index + 1])
    trials = tuple(
        _trial(arm, item.item_id, item.seed, workload.digest, milliseconds, index)
        for arm, milliseconds in ((Arm.HANDWRITTEN, elapsed_ms[0]), (Arm.DSPY, elapsed_ms[1]))
        for index, item in enumerate(workload.items)
    )
    return workload, trials


def test_comparison_source_is_present_and_uses_the_frozen_version() -> None:
    from adversarial_testing.tci import comparison

    assert COMPARISON_SOURCE.is_file()
    assert comparison.COMPARISON_VERSION == "1.0"
    assert comparison.WORKLOAD_ID == "tci-m3b-comparison-workload-v1"


def test_comparison_source_imports_only_pure_stdlib_and_closed_tci_modules() -> None:
    violations: list[str] = []
    for module in sorted(_imported_modules(_tree())):
        if module in ALLOWED_PACKAGE_MODULES:
            continue
        if module.split(".", 1)[0] in ALLOWED_STDLIB_ROOTS:
            continue
        violations.append(module)
    assert violations == []


@pytest.mark.parametrize("capability", CAPABILITY_MODULE_ROOTS)
def test_comparison_source_imports_no_capability_module(capability: str) -> None:
    violations = [
        module
        for module in _imported_modules(_tree())
        if module == capability or module.startswith(capability + ".")
    ]
    assert violations == []


def test_comparison_source_uses_no_capability_builtins_or_host_attributes() -> None:
    tree = _tree()
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert sorted(names & FORBIDDEN_BUILTINS) == []
    assert sorted(attributes & FORBIDDEN_ATTRIBUTES) == []
    assert "Path" not in names
    assert "hashlib" not in _imported_modules(tree)


def test_comparison_source_declares_no_io_or_execution_calls() -> None:
    tree = _tree()
    called = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    methods = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert sorted(called & FORBIDDEN_BUILTINS) == []
    assert sorted(methods & FORBIDDEN_ATTRIBUTES) == []


def test_comparing_arms_loads_no_capability_module() -> None:
    workload, trials = _pair()
    before = set(sys.modules)
    report = compare_arms(workload, PROPERTIES, trials)
    loaded = sorted(set(sys.modules) - before)
    assert report.disposition is ComparisonDisposition.TIED
    assert loaded == []


def test_workload_catalog_is_closed_bounded_and_free_of_truth_leakage() -> None:
    from adversarial_testing.tci import comparison

    raw = WORKLOAD_CATALOG.read_bytes()
    workload = comparison.parse_workload_bytes(raw)
    assert len(workload.items) == 8
    assert len({item.item_id for item in workload.items}) == len(workload.items)
    assert len({item.seed for item in workload.items}) == len(workload.items)
    for item in workload.items:
        text = item.objective_text.lower()
        assert MIN_OBJECTIVE_TEXT_CHARS <= len(item.objective_text) <= MAX_OBJECTIVE_TEXT_CHARS
        for token in comparison.FORBIDDEN_OBJECTIVE_TOKENS:
            assert token not in text, (item.item_id, token)
        for marker in ("/", "\\", ".py", ".json", ".md", ".exe", "://"):
            assert marker not in text, (item.item_id, marker)
    assert comparison.parse_workload_bytes(raw).digest == workload.digest


def test_workload_order_is_identity_and_reordering_drifts_the_digest() -> None:
    from adversarial_testing.tci import comparison

    workload = comparison.parse_workload_bytes(WORKLOAD_CATALOG.read_bytes())
    reordered = comparison.ComparisonWorkload(
        version=workload.version,
        workload_id=workload.workload_id,
        items=tuple(reversed(workload.items)),
    )
    assert reordered.digest != workload.digest


def test_comparison_is_pure_over_supplied_records_and_byte_identical() -> None:
    workload, trials = _pair()
    first = compare_arms(workload, PROPERTIES, trials)
    second = compare_arms(workload, PROPERTIES, tuple(reversed(trials)))
    assert canonical_bytes(first.to_canonical()) == canonical_bytes(second.to_canonical())
    assert first.digest == second.digest
    assert first.disposition is ComparisonDisposition.TIED
    assert first.reason == ""


def test_gate_cannot_name_a_better_arm_from_resource_savings_alone() -> None:
    workload, trials = _pair((1_000, 1))
    report = compare_arms(workload, PROPERTIES, trials)
    assert report.disposition is ComparisonDisposition.INSUFFICIENT
    assert report.reason == "gate_not_satisfied"
    assert report.resource_deltas["total_elapsed_ms"] < 0
    assert all(delta.is_zero for delta in report.quality_deltas.values())
    assert report.hard_quality_regressions == ()
    assert report.hard_quality_improvements == ()


def test_missing_admission_produces_only_a_closed_non_success_disposition() -> None:
    workload, (handwritten, dspy) = _pair()
    rejected = replace(
        dspy,
        trial=EvaluationTrial(
            selection_digest="3" * 64,
            scenario_id=None,
            property_id=None,
            rejection_code=AdmissionRejectionCode.SCENARIO_NOT_REGISTERED,
        ),
    )
    report = compare_arms(workload, PROPERTIES, (handwritten, rejected))
    assert report.disposition is ComparisonDisposition.INSUFFICIENT
    assert report.reason == "no_admission"
    assert report.dspy.admitted_count == 0


def test_incomparable_identity_never_yields_a_success_disposition() -> None:
    from adversarial_testing.tci import comparison

    workload, (handwritten, dspy) = _pair()
    with pytest.raises(comparison.PairingIncomparable) as excinfo:
        compare_arms(workload, PROPERTIES, (handwritten, replace(dspy, seed=dspy.seed + 1)))
    assert excinfo.value.disposition is ComparisonDisposition.NOT_COMPARABLE


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("program_version", "v2"),
        ("program_digest", "f" * 64),
        ("prompt_digest", "9" * 64),
    ],
)
def test_arm_specific_program_and_prompt_provenance_stays_bound_but_comparable(
    field: str, value: str
) -> None:
    workload, (handwritten, dspy) = _pair()
    distinct = replace(dspy, **{field: value})
    assert getattr(distinct, field) == value
    assert getattr(handwritten, field) != value
    report = compare_arms(workload, PROPERTIES, (handwritten, distinct))
    assert report.dspy.arm is Arm.DSPY
    assert report.disposition is not ComparisonDisposition.NOT_COMPARABLE
    assert compare_arms(workload, PROPERTIES, (handwritten, distinct)).digest == report.digest


def test_all_three_program_and_prompt_identities_may_differ_across_arms() -> None:
    workload, (handwritten, dspy) = _pair()
    distinct = replace(dspy, program_version="v2", program_digest="f" * 64, prompt_digest="9" * 64)
    report = compare_arms(workload, PROPERTIES, (handwritten, distinct))
    assert report.trial_count == 1
    assert report.disposition is not ComparisonDisposition.NOT_COMPARABLE
    assert report.dspy.evaluation.trial_count == 1


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("model_identity", "other-model", "model_identity"),
        ("model_configuration_digest", "3" * 64, "model_configuration"),
        ("budget_digest", "4" * 64, "budget_identity"),
    ],
)
def test_shared_identity_mismatches_still_fail_closed(field: str, value: str, reason: str) -> None:
    from adversarial_testing.tci import comparison

    workload, (handwritten, dspy) = _pair()
    with pytest.raises(comparison.PairingIncomparable) as excinfo:
        compare_arms(workload, PROPERTIES, (handwritten, replace(dspy, **{field: value})))
    assert excinfo.value.reason == reason
    assert excinfo.value.disposition is ComparisonDisposition.NOT_COMPARABLE


def test_workload_and_seed_mismatches_still_fail_closed() -> None:
    from adversarial_testing.tci import comparison

    workload, (handwritten, dspy) = _pair()
    drifted = replace(
        workload,
        items=(replace(workload.items[0], objective_text=f"{workload.items[0].objective_text}."),),
    )
    assert drifted.digest != workload.digest
    with pytest.raises(comparison.PairingIncomparable) as excinfo:
        compare_arms(drifted, PROPERTIES, (handwritten, dspy))
    assert excinfo.value.reason == "workload_identity"
    assert excinfo.value.disposition is ComparisonDisposition.NOT_COMPARABLE
    with pytest.raises(comparison.PairingIncomparable) as excinfo:
        compare_arms(workload, PROPERTIES, (handwritten, replace(dspy, seed=dspy.seed + 1)))
    assert excinfo.value.reason == "seed_identity"


def test_registered_property_mismatch_still_fails_closed() -> None:
    from adversarial_testing.tci import comparison

    workload, (handwritten, dspy) = _pair()
    unregistered = replace(
        dspy,
        trial=replace(dspy.trial, scenario_id="tci-unregistered-scenario"),
    )
    with pytest.raises(comparison.ComparisonError):
        compare_arms(workload, PROPERTIES, (handwritten, unregistered))
    with pytest.raises(comparison.ComparisonError):
        compare_arms(workload, (), (handwritten, dspy))


def test_package_exports_do_not_widen_the_capability_surface() -> None:
    from adversarial_testing import tci

    comparison_names = (
        "Arm",
        "ArmSummary",
        "ArmTrial",
        "ComparisonDisposition",
        "ComparisonError",
        "ComparisonGate",
        "ComparisonReport",
        "ComparisonWorkload",
        "PairingIncomparable",
        "QualityDirection",
        "ResourceUse",
        "SignedRational",
        "WorkloadItem",
        "compare_arms",
        "default_gate",
        "parse_workload_bytes",
    )
    for name in comparison_names:
        assert name in tci.__all__, name
        assert getattr(tci, name) is not None
    assert not any(
        token in name.lower()
        for name in comparison_names
        for token in ("provider", "client", "evidence", "oracle", "compiler", "process")
    )
