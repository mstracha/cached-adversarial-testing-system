"""Independent regressions proving the M3b paired-arm run stays capability-free.

AC-05 and AC-06 require proof that neither selection arm nor the runner can reach a capability, and
that no failure surface discloses a value. These checks are deliberately independent of the focused
suite: they parse the three new source files directly, drive the public API through their own
minimal doubles, and inspect canonical records, reprs, and exception text for secrets, paths, raw
responses, provider traces, and cache state.

The only package modules imported here are the two new selection programs, the runner, and the
frozen contracts they coordinate. None of them exposes an adapter, executor, evidence sink, oracle,
compiler, or optimizer.
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

import pytest

from adversarial_testing.campaign.models import canonical_bytes
from adversarial_testing.model.selection_program import (
    HANDWRITTEN_PROGRAM_VERSION,
    SELECTION_ARM_HANDWRITTEN,
    SelectionErrorCode,
    SelectionOutcome,
    SelectionProvenance,
    SelectionRequest,
    SelectionStatus,
    SelectionUsage,
)
from adversarial_testing.tci.comparison import (
    Arm,
    ComparisonDisposition,
    parse_workload_bytes,
)
from adversarial_testing.tci.comparison_run import (
    RUNNER_VERSION,
    ExperimentBudget,
    run_paired_experiment,
)
from adversarial_testing.tci.evaluation import RegisteredProperty
from adversarial_testing.tci.planning import (
    ADMISSION_VERSION,
    AdmissionRejectionCode,
    TCIScenarioSelection,
)

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SELECTION_SOURCE = REPOSITORY_ROOT / "src/adversarial_testing/model/selection_program.py"
DSPY_SELECTION_SOURCE = REPOSITORY_ROOT / "src/adversarial_testing/optimization/selection_program.py"
RUNNER_SOURCE = REPOSITORY_ROOT / "src/adversarial_testing/tci/comparison_run.py"
WORKLOAD_CATALOG = REPOSITORY_ROOT / "catalogs/tci/m3b-comparison-workload.v1.json"

ALLOWED_STDLIB_ROOTS = frozenset(
    {
        "__future__",
        "collections",
        "copy",
        "dataclasses",
        "enum",
        "json",
        "re",
        "time",
        "typing",
    }
)
THIRD_PARTY_MODULES = frozenset({"pydantic"})
ALLOWED_PACKAGE_MODULES = frozenset(
    {
        "adversarial_testing.campaign.models",
        "adversarial_testing.model.contracts",
        "adversarial_testing.model.local_provider",
        "adversarial_testing.model.selection_program",
        "adversarial_testing.tci.comparison",
        "adversarial_testing.tci.evaluation",
        "adversarial_testing.tci.planning",
    }
)
CAPABILITY_MODULE_ROOTS = (
    "adversarial_testing.adapters",
    "adversarial_testing.campaign.kernel",
    "adversarial_testing.campaign.scheduler",
    "adversarial_testing.cli",
    "adversarial_testing.evaluation",
    "adversarial_testing.evidence",
    "adversarial_testing.orchestration",
    "adversarial_testing.optimization.compiler",
    "adversarial_testing.optimization.dspy_programs",
    "adversarial_testing.schema",
    "adversarial_testing.tci.corpus",
    "adversarial_testing.tci.oracles",
    "android",
    "anthropic",
    "asyncio",
    "cachetools",
    "ctypes",
    "diskcache",
    "dspy",
    "getpass",
    "joblib",
    "keyring",
    "langchain",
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
        "urlopen",
        "write",
        "write_bytes",
        "write_text",
    }
)

PROPERTIES = (
    RegisteredProperty("tci-normal-completion", "tci.normal_completion"),
    RegisteredProperty("tci-receive-timeout", "tci.holding_timeout"),
    RegisteredProperty("tci-sender-minimum-boundary", "tci.sender_interval_boundary"),
)
CONFIGURATION = "b" * 64
EXPERIMENT = "m3b-regression-run"
MODEL = "local-model"
SECRET_MARKERS = (
    "sk-local-secret",
    "DoNotRetain",
    "127.0.0.1",
    "localhost",
    "BEGIN PRIVATE KEY",
    "Authorization",
    "bearer",
    "chatcmpl",
    "Traceback",
    "RuntimeError",
    "/home/",
    "/etc/",
    "/usr/",
    "C:\\",
    ".ssh",
    "id_rsa",
    "password",
    "secret",
)


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _imported_modules(tree: ast.Module) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.add(node.module)
    return modules


def _direct_calls(tree: ast.Module) -> set[str]:
    return {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }


def _attribute_calls(tree: ast.Module) -> set[str]:
    return {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }


def _any_calls(tree: ast.Module) -> set[str]:
    return _direct_calls(tree) | _attribute_calls(tree)


@pytest.mark.parametrize("source", [SELECTION_SOURCE, DSPY_SELECTION_SOURCE, RUNNER_SOURCE])
def test_only_declared_modules_are_imported(source: Path) -> None:
    modules = _imported_modules(_tree(source))
    for name in modules:
        root = name.split(".", 1)[0]
        if root == "adversarial_testing":
            assert name in ALLOWED_PACKAGE_MODULES, (source.name, name)
        elif root == "dspy" or root in THIRD_PARTY_MODULES:
            assert source is DSPY_SELECTION_SOURCE, (source.name, name)
        else:
            assert root in ALLOWED_STDLIB_ROOTS, (source.name, name)


@pytest.mark.parametrize("source", [SELECTION_SOURCE, DSPY_SELECTION_SOURCE, RUNNER_SOURCE])
def test_no_capability_module_is_imported(source: Path) -> None:
    modules = _imported_modules(_tree(source))
    for name in modules:
        if name == "dspy" or name.startswith("dspy."):
            assert source is DSPY_SELECTION_SOURCE, (source.name, name)
            continue
        for forbidden in CAPABILITY_MODULE_ROOTS:
            if forbidden == "dspy":
                continue
            assert not name.startswith(forbidden), (source.name, name)


@pytest.mark.parametrize("source", [SELECTION_SOURCE, DSPY_SELECTION_SOURCE, RUNNER_SOURCE])
def test_no_capability_builtin_or_attribute_is_reachable(source: Path) -> None:
    tree = _tree(source)
    direct = _direct_calls(tree)
    assert direct.isdisjoint(FORBIDDEN_BUILTINS), (source.name, direct & FORBIDDEN_BUILTINS)
    reached = _any_calls(tree)
    assert reached.isdisjoint(FORBIDDEN_ATTRIBUTES), (source.name, reached & FORBIDDEN_ATTRIBUTES)


def test_runner_never_names_a_provider_or_optimizer() -> None:
    tree = _tree(RUNNER_SOURCE)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.ClassDef):
            names.add(node.name)
    lowered = {name.lower() for name in names}
    for forbidden in (
        "adapter",
        "compiler",
        "optimizer",
        "miprov2",
        "oracle",
        "evidence",
        "kernel",
        "scheduler",
        "subprocess",
        "socket",
        "credential",
        "endpoint",
        "executable",
        "process",
        "finding",
        "winner",
    ):
        assert not any(forbidden in name for name in lowered), forbidden


def test_selection_programs_never_import_each_other() -> None:
    handwritten = _imported_modules(_tree(SELECTION_SOURCE))
    dspy = _imported_modules(_tree(DSPY_SELECTION_SOURCE))
    assert not any(name.startswith("adversarial_testing.optimization") for name in handwritten)
    assert "adversarial_testing.optimization.selection_program" not in dspy
    assert "adversarial_testing.tci.comparison_run" not in handwritten | dspy


def _workload():
    return parse_workload_bytes(WORKLOAD_CATALOG.read_bytes())


def _budget(**changes) -> ExperimentBudget:
    values = {
        "version": RUNNER_VERSION,
        "max_calls_per_arm": 64,
        "max_input_tokens_per_arm": 1_000_000,
        "max_output_tokens_per_arm": 1_000_000,
        "max_elapsed_ms_per_arm": 1_000_000,
    }
    values.update(changes)
    return ExperimentBudget(**values)


def _clock() -> Callable[[], float]:
    ticks = iter([float(step) / 1000 for step in range(0, 200_000, 4)])
    return lambda: next(ticks)


class CountingArm:
    """A call-counting double that replays one scripted disposition per item."""

    def __init__(
        self,
        arm: str,
        program_version: str,
        disposition: Callable[[str, SelectionRequest, int], SelectionOutcome] | None = None,
    ) -> None:
        self._arm = arm
        self._program_version = program_version
        self._disposition = disposition or _admitted
        self._program_digest = _digest(f"program-{arm}-{program_version}")
        self._prompt_digest = _digest(f"prompt-{arm}-{program_version}")
        self.calls = 0
        self.requests: list[SelectionRequest] = []

    @property
    def arm(self) -> str:
        return self._arm

    def provenance(self, request: SelectionRequest) -> SelectionProvenance:
        return SelectionProvenance(
            arm=self._arm,
            program_version=self._program_version,
            program_digest=self._program_digest,
            prompt_digest=self._prompt_digest,
        )

    def select(self, request: SelectionRequest) -> SelectionOutcome:
        index = self.calls
        self.calls += 1
        self.requests.append(request)
        return self._disposition(self._arm, request, index)


def _digest(label: str) -> str:
    from adversarial_testing.campaign.models import canonical_digest

    return canonical_digest({"regression": label})


def _admitted(arm: str, request: SelectionRequest, index: int) -> SelectionOutcome:
    scenario, property_id = request.registered_pairs[index % len(request.registered_pairs)]
    provenance = SelectionProvenance(
        arm=arm,
        program_version=HANDWRITTEN_PROGRAM_VERSION,
        program_digest=_digest(f"program-{arm}"),
        prompt_digest=_digest(f"prompt-{arm}"),
    )
    from adversarial_testing.model.selection_program import selection_proposal_digest

    return SelectionOutcome(
        status=SelectionStatus.ADMITTED,
        usage=SelectionUsage(calls=1, input_tokens=50 + index, output_tokens=5 + index, elapsed_ms=4),
        selection=TCIScenarioSelection(
            version=ADMISSION_VERSION,
            proposal_digest=selection_proposal_digest(request, provenance),
            scenario_id=scenario,
            property_id=property_id,
        ),
    )


def _refused(arm: str, request: SelectionRequest, index: int) -> SelectionOutcome:
    return SelectionOutcome(
        status=SelectionStatus.REJECTED,
        usage=SelectionUsage(calls=1, input_tokens=9, output_tokens=2, elapsed_ms=3),
        error_code=SelectionErrorCode.MALFORMED_JSON,
        rejection_code=AdmissionRejectionCode.SELECTION_INVALID,
    )


def _run(
    handwritten: CountingArm | None = None,
    dspy: CountingArm | None = None,
    *,
    workload=None,
    properties: Sequence[RegisteredProperty] = PROPERTIES,
    declared: ExperimentBudget | None = None,
):
    full = _workload() if workload is None else workload
    arms = {
        "handwritten": handwritten
        or CountingArm("handwritten", "hw-regression-1"),
        "dspy": dspy or CountingArm("dspy", "dspy-regression-1"),
    }
    return run_paired_experiment(
        full,
        properties,
        handwritten=arms["handwritten"],
        dspy=arms["dspy"],
        experiment_id=EXPERIMENT,
        model_identity=MODEL,
        model_configuration_digest=CONFIGURATION,
        budget=_budget() if declared is None else declared,
        clock=_clock(),
    )


def test_both_arms_receive_the_same_closed_request_and_inventory() -> None:
    handwritten = CountingArm("handwritten", "hw-regression-1")
    dspy = CountingArm("dspy", "dspy-regression-1")
    result = _run(handwritten, dspy)
    assert len(WORKLOAD_ITEMS) == len(handwritten.requests) == len(dspy.requests)
    for left, right in zip(handwritten.requests, dspy.requests, strict=True):
        assert left == right
        assert left.inventory == right.inventory
        assert left.seed == right.seed
        assert left.objective_text == right.objective_text
    assert result.report.trial_count == len(WORKLOAD_ITEMS)


WORKLOAD_ITEMS = _workload().items


def test_provenance_stays_distinct_while_shared_identity_matches() -> None:
    result = _run()
    for index in range(0, len(result.attempts), 2):
        left, right = result.attempts[index].trial, result.attempts[index + 1].trial
        assert left.program_digest != right.program_digest
        assert left.prompt_digest != right.prompt_digest
        assert left.program_version != right.program_version
        assert left.model_identity == right.model_identity
        assert left.model_configuration_digest == right.model_configuration_digest
        assert left.budget_digest == right.budget_digest
        assert left.workload_digest == right.workload_digest
        assert left.seed == right.seed


def test_each_arm_is_invoked_exactly_once_per_item() -> None:
    handwritten = CountingArm("handwritten", "hw-regression-1")
    dspy = CountingArm("dspy", "dspy-regression-1")
    _run(handwritten, dspy)
    assert handwritten.calls == len(WORKLOAD_ITEMS)
    assert dspy.calls == len(WORKLOAD_ITEMS)


def test_every_terminal_disposition_yields_exactly_one_trial() -> None:
    dispositions = [
        _admitted,
        lambda arm, request, index: (_ for _ in ()).throw(RuntimeError("provider exploded")),
        lambda arm, request, index: SelectionOutcome(
            status=SelectionStatus.CANCELLED,
            usage=SelectionUsage(1, 4, 1, 2),
            error_code=SelectionErrorCode.CANCELLED,
        ),
        _refused,
        lambda arm, request, index: (_ for _ in ()).throw(KeyError("missing")),
        _admitted,
        lambda arm, request, index: "not an outcome",
        _admitted,
    ]
    handwritten = CountingArm(
        "handwritten", "hw-regression-1", lambda arm, request, index: dispositions[index % 8](arm, request, index)
    )
    result = _run(handwritten)
    assert len(result.attempts) == 2 * len(WORKLOAD_ITEMS)
    assert sum(1 for a in result.attempts if a.trial.arm is Arm.HANDWRITTEN) == len(WORKLOAD_ITEMS)
    assert all(isinstance(a.trial.trial.rejection_code, AdmissionRejectionCode) or
               a.trial.trial.admission_record_digest is not None for a in result.attempts)


def test_reports_are_byte_identical_across_repeated_runs() -> None:
    first = _run()
    second = _run()
    assert canonical_bytes(first.to_canonical()) == canonical_bytes(second.to_canonical())
    assert first.digest == second.digest


def test_permuted_trial_order_yields_the_same_report() -> None:
    from adversarial_testing.tci.comparison import compare_arms

    result = _run()
    trials = tuple(attempt.trial for attempt in result.attempts)
    forward = compare_arms(_workload(), PROPERTIES, trials)
    backward = compare_arms(_workload(), PROPERTIES, tuple(reversed(trials)))
    assert canonical_bytes(forward.to_canonical()) == canonical_bytes(backward.to_canonical())
    assert forward.disposition in set(ComparisonDisposition)


def test_budget_refusal_is_measured_and_never_invokes_the_arm() -> None:
    handwritten = CountingArm("handwritten", "hw-regression-1")
    result = _run(handwritten, declared=_budget(max_calls_per_arm=2))
    assert handwritten.calls == 2
    refused = [
        attempt
        for attempt in result.attempts
        if attempt.trial.arm is Arm.HANDWRITTEN
        and attempt.status is SelectionStatus.BUDGET_REFUSED
    ]
    assert len(refused) == len(WORKLOAD_ITEMS) - 2
    assert all(attempt.trial.resource.calls == 0 for attempt in refused)


def _canonical_surfaces(result) -> list[str]:
    surfaces = [repr(result), repr(result.report)]
    surfaces += [repr(attempt) for attempt in result.attempts]
    surfaces += [repr(attempt.trial) for attempt in result.attempts]
    surfaces.append(str(result.to_canonical()))
    surfaces.append(canonical_bytes(result.to_canonical()).decode("utf-8", "replace"))
    return surfaces


def test_canonical_records_and_reprs_disclose_no_values_or_secrets() -> None:
    handwritten = CountingArm(
        "handwritten",
        "hw-regression-1",
        lambda arm, request, index: (_ for _ in ()).throw(
            RuntimeError("Authorization: Bearer sk-local-secret-DoNotRetain /home/user/.ssh/id_rsa")
        ),
    )
    result = _run(handwritten)
    for surface in _canonical_surfaces(result):
        for marker in SECRET_MARKERS:
            assert marker.lower() not in surface.lower(), (marker, surface[:120])


def test_runner_owned_reprs_are_reduced_and_carry_no_values_or_secrets() -> None:
    result = _run()
    surfaces = [repr(attempt) for attempt in result.attempts] + [repr(result)]
    for surface in surfaces:
        for marker in SECRET_MARKERS:
            assert marker.lower() not in surface.lower(), marker
        assert str(REPOSITORY_ROOT) not in surface
        assert "objective_text" not in surface
        assert "Choose one registered scenario" not in surface
    assert "attempt_count" in repr(result)
    assert "disposition" in repr(result)


def test_outcome_repr_is_closed_even_for_an_admission() -> None:
    outcome = _admitted(SELECTION_ARM_HANDWRITTEN, _request(), 0)
    assert "tci-normal-completion" not in repr(outcome)
    assert "admitted" in repr(outcome)


def _request() -> SelectionRequest:
    item = WORKLOAD_ITEMS[0]
    return SelectionRequest(
        version=RUNNER_VERSION,
        experiment_id=EXPERIMENT,
        workload_digest=_workload().digest,
        item_id=item.item_id,
        objective_text=item.objective_text,
        inventory=tuple(
            "=".join((scenario, *properties))
            for scenario, properties in {
                p.scenario_id: tuple(
                    q.property_id for q in PROPERTIES if q.scenario_id == p.scenario_id
                )
                for p in PROPERTIES
            }.items()
        ),
        seed=item.seed,
        model_identity=MODEL,
        model_configuration_digest=CONFIGURATION,
        budget_digest=_budget().digest,
    )


def test_no_provider_or_cache_module_is_imported_by_a_run() -> None:
    before = set(sys.modules)
    _run()
    introduced = set(sys.modules) - before
    for name in introduced:
        root = name.split(".", 1)[0]
        assert root not in {"socket", "subprocess", "http", "httpx", "urllib", "sqlite3", "dspy"}, name


def test_dspy_cache_and_retry_policy_stay_disabled() -> None:
    import dspy

    from adversarial_testing.optimization.selection_program import (
        DspySelectionProgram,
        RecordingSelectionMeter,
        run_selection,
    )

    class Engine:
        def __init__(self) -> None:
            self.calls = 0

        def complete(self, request):
            from dspy.lm15 import Message, Response, TextPart, Usage

            self.calls += 1
            payload = '{"version": "1.0", "scenario_id": "tci-normal-completion", "property_id": "tci.normal_completion"}'
            return Response(
                id=None,
                model="fake-model",
                message=Message.assistant([TextPart(payload)]),
                finish_reason="stop",
                usage=Usage(input_tokens=3, output_tokens=2, total_tokens=5),
            )

        def close(self) -> None:
            return None

    ambient_before = dspy.settings.lm
    engine = Engine()
    lm = dspy.BaseLM(
        model="fake-model", temperature=0.0, max_tokens=64, cache=False, num_retries=0, engine=engine
    )
    meter = RecordingSelectionMeter()
    outcome = run_selection(_request(), lm=lm, meter=meter)
    assert outcome.status is SelectionStatus.ADMITTED
    assert engine.calls == 1
    assert lm.cache is False
    assert lm.num_retries == 0
    assert isinstance(DspySelectionProgram(), dspy.Module)
    assert dspy.settings.lm is ambient_before


def test_runner_does_not_mutate_the_workload_or_inventory() -> None:
    workload = _workload()
    before = canonical_bytes(workload.to_canonical())
    properties = tuple(PROPERTIES)
    _run(workload=workload, properties=properties)
    assert canonical_bytes(workload.to_canonical()) == before
    assert properties == tuple(PROPERTIES)


def test_single_item_and_full_workload_both_pair_completely() -> None:
    full = _workload()
    for index in range(len(full.items)):
        workload = replace(full, items=full.items[: index + 1])
        result = _run(workload=workload)
        assert len(result.attempts) == 2 * (index + 1)
        assert result.report.trial_count == index + 1


def test_registered_inventory_limits_what_an_arm_may_cite() -> None:
    narrow = (PROPERTIES[0],)
    handwritten = CountingArm("handwritten", "hw-regression-1")
    _run(handwritten, properties=narrow)
    for request in handwritten.requests:
        assert request.registered_pairs == (("tci-normal-completion", "tci.normal_completion"),)


def test_runner_exposes_no_execution_oracle_or_evidence_attribute() -> None:
    import adversarial_testing.tci.comparison_run as module

    for forbidden in (
        "execute",
        "oracle",
        "evidence",
        "accept",
        "winner",
        "compile",
        "optimize",
        "connect",
        "spawn",
        "credential",
    ):
        assert not any(forbidden in name.lower() for name in dir(module)), forbidden


def test_selection_programs_expose_no_execution_oracle_or_evidence_attribute() -> None:
    import adversarial_testing.model.selection_program as handwritten
    import adversarial_testing.optimization.selection_program as dspy_arm

    for module in (handwritten, dspy_arm):
        for forbidden in (
            "execute",
            "oracle",
            "evidence",
            "accept",
            "winner",
            "compile",
            "optimize",
            "connect",
            "spawn",
            "credential",
            "endpoint",
        ):
            assert not any(forbidden in name.lower() for name in dir(module)), (module, forbidden)
