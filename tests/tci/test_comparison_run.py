"""Determinism, coverage, metering, and authority tests for the paired-arm runner.

Every arm is an injected in-process double, so the runner is exercised without a provider, a
filesystem, a subprocess, or a network, and no test reads configuration from the environment.
"""

from __future__ import annotations

import ast
import inspect
import pathlib
from collections.abc import Callable, Sequence
from typing import Any

import pytest

from adversarial_testing.campaign.models import canonical_digest
from adversarial_testing.model.selection_program import (
    HANDWRITTEN_PROGRAM_VERSION,
    SelectionErrorCode,
    SelectionOutcome,
    SelectionProvenance,
    SelectionRequest,
    SelectionStatus,
    SelectionUsage,
    derived_admission_identity,
    selection_proposal_digest,
)
from adversarial_testing.tci.comparison import (
    WORKLOAD_ID,
    Arm,
    ArmTrial,
    ComparisonDisposition,
    ComparisonError,
    ComparisonWorkload,
    PairingIncomparable,
    ResourceUse,
    WorkloadItem,
    parse_workload_bytes,
)
from adversarial_testing.tci.comparison_run import (
    MAX_BUDGET_CALLS,
    RUNNER_VERSION,
    ArmAttempt,
    ExperimentBudget,
    PairedRunResult,
    SelectionArm,
    inventory_from_properties,
    run_paired_experiment,
)
from adversarial_testing.tci.evaluation import EvaluationTrial, RegisteredProperty
from adversarial_testing.tci.planning import (
    ADMISSION_VERSION,
    AdmissionRejectionCode,
    TCIScenarioSelection,
)

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKLOAD = parse_workload_bytes((ROOT / "catalogs/tci/m3b-comparison-workload.v1.json").read_bytes())
PROPERTIES = (
    RegisteredProperty("tci-normal-completion", "tci.normal_completion"),
    RegisteredProperty("tci-receive-timeout", "tci.holding_timeout"),
    RegisteredProperty("tci-receive-timeout", "tci.terminal_reconciliation"),
    RegisteredProperty("tci-sender-minimum-boundary", "tci.sender_interval_boundary"),
)
INVENTORY = (
    "tci-normal-completion=tci.normal_completion",
    "tci-receive-timeout=tci.holding_timeout=tci.terminal_reconciliation",
    "tci-sender-minimum-boundary=tci.sender_interval_boundary",
)
CONFIGURATION = "b" * 64
EXPERIMENT = "m3b-experiment-000001"
MODEL = "local-model"


def budget(**changes: Any) -> ExperimentBudget:
    values: dict[str, Any] = {
        "version": RUNNER_VERSION,
        "max_calls_per_arm": 64,
        "max_input_tokens_per_arm": 1_000_000,
        "max_output_tokens_per_arm": 1_000_000,
        "max_elapsed_ms_per_arm": 1_000_000,
    }
    values.update(changes)
    return ExperimentBudget(**values)


def clock() -> Callable[[], float]:
    ticks = iter([float(step) / 1000 for step in range(0, 100_000, 5)])

    def next_tick() -> float:
        return next(ticks)

    return next_tick


def selection(request: SelectionRequest, arm: str, scenario: str, prop: str) -> TCIScenarioSelection:
    from adversarial_testing.model.selection_program import SelectionProvenance as _Provenance

    provenance = _Provenance(
        arm=arm,
        program_version=HANDWRITTEN_PROGRAM_VERSION,
        program_digest=canonical_digest({"program": arm}),
        prompt_digest=canonical_digest({"prompt": arm}),
    )
    return TCIScenarioSelection(
        version=ADMISSION_VERSION,
        proposal_digest=selection_proposal_digest(request, provenance),
        scenario_id=scenario,
        property_id=prop,
    )


class ScriptedArm:
    """An injected arm that replays one scripted disposition per item."""

    def __init__(
        self,
        arm: str,
        program_version: str,
        script: Callable[[SelectionRequest, int], SelectionOutcome],
    ) -> None:
        self._arm = arm
        self._program_version = program_version
        self._script = script
        self._program_digest = canonical_digest({"program": arm, "version": program_version})
        self._prompt_digest = canonical_digest({"prompt": arm, "version": program_version})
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
        index = len(self.requests)
        self.requests.append(request)
        return self._script(request, index)


def admitted(arm: str, program_version: str) -> Callable[[SelectionRequest, int], SelectionOutcome]:
    def script(request: SelectionRequest, index: int) -> SelectionOutcome:
        scenario, prop = request.registered_pairs[index % len(request.registered_pairs)]
        return SelectionOutcome(
            status=SelectionStatus.ADMITTED,
            usage=SelectionUsage(
                calls=1,
                input_tokens=100 + index,
                output_tokens=10 + index,
                elapsed_ms=7,
            ),
            selection=selection(request, arm, scenario, prop),
        )

    return script


def scripted(
    arm: str,
    program_version: str,
    dispositions: Sequence[SelectionOutcome],
) -> ScriptedArm:
    queue = list(dispositions)

    def script(request: SelectionRequest, index: int) -> SelectionOutcome:
        if index < len(queue):
            entry = queue[index]
            if isinstance(entry, BaseException):
                raise entry
            return entry
        return SelectionOutcome(
            status=SelectionStatus.REJECTED,
            usage=SelectionUsage(1, 1, 1, 1),
            error_code=SelectionErrorCode.MALFORMED_JSON,
            rejection_code=AdmissionRejectionCode.SELECTION_INVALID,
        )

    return ScriptedArm(arm, program_version, script)


def failure(
    status: SelectionStatus = SelectionStatus.PROVIDER_FAILED,
    code: SelectionErrorCode = SelectionErrorCode.TRANSPORT_ERROR,
) -> SelectionOutcome:
    return SelectionOutcome(status=status, usage=SelectionUsage(1, 3, 1, 2), error_code=code)


def run(
    handwritten: SelectionArm | None = None,
    dspy: SelectionArm | None = None,
    *,
    workload: ComparisonWorkload = WORKLOAD,
    properties: Sequence[RegisteredProperty] = PROPERTIES,
    declared: ExperimentBudget | None = None,
    **changes: Any,
) -> PairedRunResult:
    arms: dict[str, SelectionArm] = {
        "handwritten": handwritten
        if handwritten is not None
        else ScriptedArm("handwritten", HANDWRITTEN_PROGRAM_VERSION, admitted("handwritten", "hw-1.0")),
        "dspy": dspy
        if dspy is not None
        else ScriptedArm("dspy", "dspy-1.0", admitted("dspy", "dspy-1.0")),
    }
    values: dict[str, Any] = {
        "handwritten": arms["handwritten"],
        "dspy": arms["dspy"],
        "experiment_id": EXPERIMENT,
        "model_identity": MODEL,
        "model_configuration_digest": CONFIGURATION,
        "budget": declared if declared is not None else budget(),
        "clock": clock(),
    }
    values.update(changes)
    return run_paired_experiment(workload, properties, **values)


def test_budget_validates_and_digests_deterministically() -> None:
    assert budget().digest == budget().digest
    assert budget(max_calls_per_arm=8).digest != budget().digest
    with pytest.raises(ValueError, match="budget version"):
        ExperimentBudget("9.9", 1, 1, 1, 1)
    for changes in (
        {"max_calls_per_arm": 0},
        {"max_input_tokens_per_arm": 0},
        {"max_output_tokens_per_arm": -1},
        {"max_elapsed_ms_per_arm": 0},
        {"max_calls_per_arm": MAX_BUDGET_CALLS + 1},
    ):
        with pytest.raises(ValueError):
            budget(**changes)


def test_inventory_projection_is_ordered_deduplicated_and_closed() -> None:
    assert inventory_from_properties(PROPERTIES) == INVENTORY
    assert inventory_from_properties(PROPERTIES) == inventory_from_properties(PROPERTIES)
    with pytest.raises(ValueError, match="duplicate"):
        inventory_from_properties(PROPERTIES + PROPERTIES[:1])
    with pytest.raises(ValueError, match="empty"):
        inventory_from_properties(())
    with pytest.raises(TypeError, match="invalid member"):
        inventory_from_properties(("not-a-property",))  # type: ignore[arg-type]


def test_run_covers_every_workload_item_in_order() -> None:
    result = run()
    assert isinstance(result, PairedRunResult)
    assert len(result.attempts) == 2 * len(WORKLOAD.items)
    order = [(attempt.trial.item_id, attempt.trial.arm) for attempt in result.attempts]
    expected = [
        (item.item_id, arm) for item in WORKLOAD.items for arm in (Arm.HANDWRITTEN, Arm.DSPY)
    ]
    assert order == expected
    assert result.report.trial_count == len(WORKLOAD.items)
    assert result.workload_digest == WORKLOAD.digest
    assert result.budget_digest == budget().digest


def test_run_is_deterministic_and_canonical() -> None:
    first = run()
    second = run()
    assert first.to_canonical() == second.to_canonical()
    assert first.digest == second.digest
    assert canonical_bytes_of(first) == canonical_bytes_of(second)


def canonical_bytes_of(result: PairedRunResult) -> bytes:
    from adversarial_testing.campaign.models import canonical_bytes

    return canonical_bytes(result.to_canonical())


def test_arms_share_identity_but_keep_distinct_provenance() -> None:
    result = run()
    for index in range(0, len(result.attempts), 2):
        handwritten, dspy = result.attempts[index].trial, result.attempts[index + 1].trial
        assert handwritten.model_identity == dspy.model_identity == MODEL
        assert handwritten.model_configuration_digest == dspy.model_configuration_digest
        assert handwritten.seed == dspy.seed
        assert handwritten.budget_digest == dspy.budget_digest
        assert handwritten.workload_digest == dspy.workload_digest
        assert handwritten.program_digest != dspy.program_digest
        assert handwritten.prompt_digest != dspy.prompt_digest
        assert handwritten.program_version != dspy.program_version


def test_each_arm_is_invoked_exactly_once_per_item_under_one_seed() -> None:
    handwritten = ScriptedArm("handwritten", "hw-1.0", admitted("handwritten", "hw-1.0"))
    dspy = ScriptedArm("dspy", "dspy-1.0", admitted("dspy", "dspy-1.0"))
    run(handwritten, dspy)
    assert [request.item_id for request in handwritten.requests] == [
        item.item_id for item in WORKLOAD.items
    ]
    assert [request.seed for request in handwritten.requests] == [
        item.seed for item in WORKLOAD.items
    ]
    assert [request.seed for request in dspy.requests] == [item.seed for item in WORKLOAD.items]
    for request in handwritten.requests:
        assert request.inventory == INVENTORY
        assert request.model_identity == MODEL
        assert request.model_configuration_digest == CONFIGURATION
        assert request.budget_digest == budget().digest
        assert request.workload_digest == WORKLOAD.digest
        assert request.experiment_id == EXPERIMENT


def test_objective_text_is_the_committed_item_objective() -> None:
    handwritten = ScriptedArm("handwritten", "hw-1.0", admitted("handwritten", "hw-1.0"))
    run(handwritten)
    for request, item in zip(handwritten.requests, WORKLOAD.items, strict=True):
        assert request.objective_text == item.objective_text


def test_metering_is_exact_and_charged_per_arm() -> None:
    result = run()
    for attempt in result.attempts:
        assert attempt.trial.resource.calls == 1
        assert attempt.trial.resource.elapsed_ms == 5
    handwritten_total = sum(
        attempt.trial.resource.input_tokens
        for attempt in result.attempts
        if attempt.trial.arm is Arm.HANDWRITTEN
    )
    assert handwritten_total == sum(100 + index for index in range(len(WORKLOAD.items)))


def test_every_terminal_non_success_still_produces_exactly_one_trial() -> None:
    dispositions = [
        failure(),
        failure(SelectionStatus.CANCELLED, SelectionErrorCode.CANCELLED),
        failure(SelectionStatus.BUDGET_REFUSED, SelectionErrorCode.BUDGET_EXHAUSTED),
        SelectionOutcome(
            status=SelectionStatus.REJECTED,
            usage=SelectionUsage(1, 2, 1, 1),
            error_code=SelectionErrorCode.MALFORMED_JSON,
            rejection_code=AdmissionRejectionCode.SELECTION_INVALID,
        ),
        RuntimeError("arm exploded"),
        TypeError("arm returned nonsense"),
        failure(),
        failure(),
    ]
    broken = scripted("handwritten", "hw-1.0", dispositions)
    result = run(broken)
    assert len(result.attempts) == 2 * len(WORKLOAD.items)
    statuses = [attempt.status for attempt in result.attempts[::2]]
    assert statuses == [
        SelectionStatus.PROVIDER_FAILED,
        SelectionStatus.CANCELLED,
        SelectionStatus.BUDGET_REFUSED,
        SelectionStatus.REJECTED,
        SelectionStatus.PROVIDER_FAILED,
        SelectionStatus.PROVIDER_FAILED,
        SelectionStatus.PROVIDER_FAILED,
        SelectionStatus.PROVIDER_FAILED,
    ]
    for attempt in result.attempts:
        assert isinstance(attempt.trial, ArmTrial)
        assert attempt.trial.admitted is (attempt.status is SelectionStatus.ADMITTED)
        if not attempt.trial.admitted:
            assert attempt.rejection_code is not None
            assert attempt.trial.trial.rejection_code is attempt.rejection_code
            assert attempt.trial.trial.scenario_id is None
            assert attempt.trial.trial.property_id is None


def test_arm_exception_reports_zero_model_calls_instead_of_rounding_up() -> None:
    broken = scripted("handwritten", "hw-1.0", [RuntimeError("failed before a model call")])
    result = run(broken)
    first = result.attempts[0]
    assert first.status is SelectionStatus.PROVIDER_FAILED
    assert first.trial.resource.calls == 0


def test_failure_details_never_leak_into_the_trial() -> None:
    broken = scripted("handwritten", "hw-1.0", [RuntimeError("secret /home/user/.ssh/id_rsa")])
    result = run(broken)
    document = result.to_canonical()
    text = repr(document)
    assert "secret" not in text
    assert "/home/user" not in text
    assert "id_rsa" not in text


def test_budget_refusal_is_measured_as_a_zero_call_trial() -> None:
    result = run(declared=budget(max_calls_per_arm=1))
    handwritten = [a for a in result.attempts if a.trial.arm is Arm.HANDWRITTEN]
    assert handwritten[0].status is SelectionStatus.ADMITTED
    for attempt in handwritten[1:]:
        assert attempt.status is SelectionStatus.BUDGET_REFUSED
        assert attempt.error_code is SelectionErrorCode.BUDGET_EXHAUSTED
        assert attempt.trial.resource == ResourceUse(0, 0, 0, 0)
    broken = scripted("handwritten", "hw-1.0", [])
    assert len(run(broken, declared=budget(max_calls_per_arm=0 if False else 1)).attempts) == 16


def test_budget_refusal_never_invokes_the_arm() -> None:
    handwritten = ScriptedArm("handwritten", "hw-1.0", admitted("handwritten", "hw-1.0"))
    run(handwritten, declared=budget(max_calls_per_arm=1))
    assert len(handwritten.requests) == 1


def test_token_and_elapsed_ceilings_refuse_further_calls() -> None:
    token_capped = run(declared=budget(max_input_tokens_per_arm=100))
    handwritten = [a for a in token_capped.attempts if a.trial.arm is Arm.HANDWRITTEN]
    assert sum(1 for a in handwritten if a.status is SelectionStatus.ADMITTED) == 1

    elapsed_capped = run(declared=budget(max_elapsed_ms_per_arm=5))
    handwritten = [a for a in elapsed_capped.attempts if a.trial.arm is Arm.HANDWRITTEN]
    assert sum(1 for a in handwritten if a.status is SelectionStatus.ADMITTED) == 1


def test_budget_is_per_arm_so_one_arm_cannot_starve_the_other() -> None:
    result = run(declared=budget(max_calls_per_arm=2))
    handwritten = [a for a in result.attempts if a.trial.arm is Arm.HANDWRITTEN]
    dspy = [a for a in result.attempts if a.trial.arm is Arm.DSPY]
    assert sum(1 for a in handwritten if a.status is SelectionStatus.ADMITTED) == 2
    assert sum(1 for a in dspy if a.status is SelectionStatus.ADMITTED) == 2


def test_pairing_completes_before_compare_arms_is_satisfied() -> None:
    result = run()
    assert result.report.disposition in set(ComparisonDisposition)
    assert result.report.trial_count == len(WORKLOAD.items)
    for item in WORKLOAD.items:
        trials = [a.trial for a in result.attempts if a.trial.item_id == item.item_id]
        assert {t.arm for t in trials} == {Arm.HANDWRITTEN, Arm.DSPY}


def test_injected_arms_are_validated_before_any_call() -> None:
    class NotAnArm:
        pass

    with pytest.raises(TypeError, match="injected selection capability"):
        run(NotAnArm())  # type: ignore[arg-type]
    mismatched = ScriptedArm("dspy", "hw-1.0", admitted("dspy", "hw-1.0"))
    with pytest.raises(ValueError, match="mismatched arm label"):
        run(mismatched)


def test_mismatched_provenance_label_is_refused() -> None:
    class LyingArm(ScriptedArm):
        def provenance(self, request: SelectionRequest) -> SelectionProvenance:
            return SelectionProvenance(
                arm="dspy",
                program_version="hw-1.0",
                program_digest=canonical_digest({"program": "dspy"}),
                prompt_digest=canonical_digest({"prompt": "dspy"}),
            )

    lying = LyingArm("handwritten", "hw-1.0", admitted("handwritten", "hw-1.0"))
    with pytest.raises(ValueError, match="mismatched provenance"):
        run(lying)


def test_non_outcome_return_value_becomes_one_closed_trial() -> None:
    class BrokenArm:
        arm = "handwritten"

        def provenance(self, request: SelectionRequest) -> SelectionProvenance:
            return SelectionProvenance(
                arm="handwritten",
                program_version="hw-1.0",
                program_digest=canonical_digest({"program": "handwritten"}),
                prompt_digest=canonical_digest({"prompt": "handwritten"}),
            )

        def select(self, request: SelectionRequest) -> Any:
            return "the model says yes"

    result = run(BrokenArm())
    handwritten = [a for a in result.attempts if a.trial.arm is Arm.HANDWRITTEN]
    assert len(handwritten) == len(WORKLOAD.items)
    assert all(a.status is SelectionStatus.PROVIDER_FAILED for a in handwritten)
    assert all(a.error_code is SelectionErrorCode.INVALID_OUTPUT for a in handwritten)


def test_run_arguments_are_strictly_validated() -> None:
    with pytest.raises(TypeError, match="ComparisonWorkload"):
        run_paired_experiment(object(), PROPERTIES, handwritten=_any_arm(), dspy=_any_arm("dspy"),
                              experiment_id=EXPERIMENT, model_identity=MODEL,
                              model_configuration_digest=CONFIGURATION, budget=budget())
    with pytest.raises(TypeError, match="ExperimentBudget"):
        run_paired_experiment(WORKLOAD, PROPERTIES, handwritten=_any_arm(), dspy=_any_arm("dspy"),
                              experiment_id=EXPERIMENT, model_identity=MODEL,
                              model_configuration_digest=CONFIGURATION, budget=object())
    with pytest.raises(ValueError, match="model_configuration_digest"):
        run(model_configuration_digest="not-a-digest")
    with pytest.raises(ValueError, match="experiment_id"):
        run(experiment_id="bad identifier")
    with pytest.raises(ValueError, match="model_identity"):
        run(model_identity="bad identifier")
    with pytest.raises(TypeError, match="clock"):
        run(clock="not-callable")


def _any_arm(arm: str = "handwritten") -> SelectionArm:
    return ScriptedArm(arm, f"{arm}-1.0", admitted(arm, f"{arm}-1.0"))


def test_duplicate_and_missing_observations_are_rejected_by_the_frozen_boundary() -> None:
    result = run()
    trials = [attempt.trial for attempt in result.attempts]
    from adversarial_testing.tci.comparison import compare_arms

    with pytest.raises(ComparisonError, match="duplicate trial"):
        compare_arms(WORKLOAD, PROPERTIES, tuple(trials) + (trials[0],))
    with pytest.raises(PairingIncomparable, match="coverage"):
        compare_arms(WORKLOAD, PROPERTIES, tuple(trials)[:-1])
    with pytest.raises(PairingIncomparable):
        compare_arms(WORKLOAD, PROPERTIES, tuple(trials[:-2]))


def test_trial_order_does_not_change_the_report() -> None:
    result = run()
    from adversarial_testing.tci.comparison import compare_arms

    shuffled = tuple(reversed([attempt.trial for attempt in result.attempts]))
    other = compare_arms(WORKLOAD, PROPERTIES, shuffled)
    assert other.to_canonical() == result.report.to_canonical()


def test_admitted_trials_carry_a_derived_admission_identity() -> None:
    result = run()
    for attempt in result.attempts:
        if not attempt.trial.admitted:
            continue
        trial = attempt.trial
        assert trial.trial.admission_record_digest is not None
        assert trial.trial.rejection_code is None
        assert trial.trial.scenario_id is not None
        assert trial.trial.property_id is not None
        assert (trial.trial.scenario_id, trial.trial.property_id) in {
            (p.scenario_id, p.property_id) for p in PROPERTIES
        }


def test_admission_identity_matches_the_shared_derivation() -> None:
    request = SelectionRequest(
        version=RUNNER_VERSION,
        experiment_id=EXPERIMENT,
        workload_digest=WORKLOAD.digest,
        item_id=WORKLOAD.items[0].item_id,
        objective_text=WORKLOAD.items[0].objective_text,
        inventory=INVENTORY,
        seed=WORKLOAD.items[0].seed,
        model_identity=MODEL,
        model_configuration_digest=CONFIGURATION,
        budget_digest=budget().digest,
    )
    candidate = selection(request, "handwritten", "tci-normal-completion", "tci.normal_completion")
    derived = derived_admission_identity(
        candidate, arm="handwritten", item_id=request.item_id
    )
    assert derived != candidate.digest
    assert derived == derived_admission_identity(
        candidate, arm="handwritten", item_id=request.item_id
    )
    assert derived != derived_admission_identity(
        candidate, arm="dspy", item_id=request.item_id
    )
    assert derived != derived_admission_identity(
        candidate, arm="handwritten", item_id="other-item"
    )


def test_paired_run_result_validates_its_own_invariants() -> None:
    result = run()
    with pytest.raises(ValueError, match="complete pairs"):
        PairedRunResult(
            version=RUNNER_VERSION,
            experiment_id=EXPERIMENT,
            workload_digest=result.workload_digest,
            budget_digest=result.budget_digest,
            attempts=result.attempts[:-1],
            report=result.report,
        )
    with pytest.raises(ValueError, match="different workload"):
        PairedRunResult(
            version=RUNNER_VERSION,
            experiment_id=EXPERIMENT,
            workload_digest=canonical_digest({"other": 1}),
            budget_digest=result.budget_digest,
            attempts=result.attempts,
            report=result.report,
        )
    with pytest.raises(TypeError, match="ComparisonReport"):
        PairedRunResult(
            version=RUNNER_VERSION,
            experiment_id=EXPERIMENT,
            workload_digest=result.workload_digest,
            budget_digest=result.budget_digest,
            attempts=result.attempts,
            report=object(),  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="paired run version"):
        PairedRunResult(
            version="9.9",
            experiment_id=EXPERIMENT,
            workload_digest=result.workload_digest,
            budget_digest=result.budget_digest,
            attempts=result.attempts,
            report=result.report,
        )


def test_arm_attempt_invariants_are_enforced() -> None:
    result = run()
    admitted_attempt = result.attempts[0]
    with pytest.raises(ValueError, match="forbids a failure code"):
        ArmAttempt(
            trial=admitted_attempt.trial,
            status=SelectionStatus.ADMITTED,
            error_code=SelectionErrorCode.TIMEOUT,
            rejection_code=None,
        )
    with pytest.raises(ValueError, match="requires a rejection code"):
        ArmAttempt(
            trial=admitted_attempt.trial,
            status=SelectionStatus.CANCELLED,
            error_code=SelectionErrorCode.CANCELLED,
            rejection_code=None,
        )
    with pytest.raises(TypeError, match="ArmTrial"):
        ArmAttempt(
            trial=object(),  # type: ignore[arg-type]
            status=SelectionStatus.CANCELLED,
            error_code=SelectionErrorCode.CANCELLED,
            rejection_code=AdmissionRejectionCode.SELECTION_INVALID,
        )


def test_repr_and_canonical_form_carry_no_values_or_paths() -> None:
    result = run()
    text = repr(result)
    assert "tci-normal-completion" not in text
    assert "objective" not in text
    assert str(ROOT) not in text
    assert "attempts" in result.to_canonical()
    assert "report" in result.to_canonical()


def test_single_item_workload_runs_and_reports() -> None:
    from dataclasses import replace

    single = replace(WORKLOAD, items=WORKLOAD.items[:1])
    result = run(workload=single)
    assert len(result.attempts) == 2
    assert result.report.trial_count == 1


def test_registered_inventory_must_cover_the_selection() -> None:
    narrow = (RegisteredProperty("tci-normal-completion", "tci.normal_completion"),)
    result = run(properties=narrow)
    assert len(result.attempts) == 2 * len(WORKLOAD.items)


def test_runner_module_stays_capability_free() -> None:
    path = pathlib.Path(inspect.getsourcefile(run_paired_experiment) or "")
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    called: set[str] = set()
    attributes: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module)
        elif isinstance(node, ast.Call):
            target = node.func
            if isinstance(target, ast.Name):
                called.add(target.id)
            elif isinstance(target, ast.Attribute):
                attributes.add(target.attr)
    forbidden_imports = (
        "socket",
        "subprocess",
        "http",
        "urllib",
        "requests",
        "httpx",
        "sqlite3",
        "tempfile",
        "pathlib",
        "os",
        "shutil",
        "multiprocessing",
        "importlib",
        "keyring",
        "getpass",
        "dspy",
        "adversarial_testing.model.local_provider",
        "adversarial_testing.model.programs",
        "adversarial_testing.model.dspy_programs",
        "adversarial_testing.optimization",
        "adversarial_testing.evidence",
        "adversarial_testing.execution",
        "adversarial_testing.campaign.kernel",
    )
    for name in imported:
        for forbidden in forbidden_imports:
            assert not name.startswith(forbidden), (name, forbidden)
    assert imported.issuperset(
        {
            "adversarial_testing.tci.comparison",
            "adversarial_testing.tci.evaluation",
            "adversarial_testing.model.selection_program",
        }
    )
    forbidden_verbs = {
        "connect",
        "system",
        "popen",
        "spawn",
        "environ",
        "getenv",
        "open",
        "write_text",
        "write_bytes",
        "eval",
        "exec",
        "compile",
        "optimize",
        "bootstrap",
        "send",
        "urlopen",
        "check_output",
        "run",
        "Popen",
    }
    assert called.isdisjoint(forbidden_verbs)
    assert attributes.isdisjoint(forbidden_verbs)
    assert "select" in attributes


def test_runner_has_no_winning_arm_or_oracle_vocabulary() -> None:
    path = pathlib.Path(inspect.getsourcefile(run_paired_experiment) or "")
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef | ast.FunctionDef):
            names.add(node.name)
        elif isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            names.add(node.value)
    lowered = {name.lower() for name in names if not name.startswith("Deterministic paired-arm")}
    for forbidden in (
        "winner",
        "winning",
        "oracle",
        "finding",
        "acceptance",
        "evidence",
        "credential",
        "endpoint",
        "executable",
        "subprocess",
        "socket",
    ):
        assert not any(forbidden in name for name in lowered), forbidden


def test_evaluation_trial_shape_is_the_frozen_one() -> None:
    result = run()
    for attempt in result.attempts:
        trial = attempt.trial.trial
        assert isinstance(trial, EvaluationTrial)
        keys = set(trial.to_canonical())
        assert keys <= {
            "selection_digest",
            "scenario_id",
            "property_id",
            "admission_record_digest",
            "rejection_code",
        }


def test_workload_identity_is_the_committed_document() -> None:
    assert WORKLOAD.workload_id == WORKLOAD_ID
    assert len(WORKLOAD.items) == 8
    assert all(isinstance(item, WorkloadItem) for item in WORKLOAD.items)
    assert run().workload_digest == WORKLOAD.digest
