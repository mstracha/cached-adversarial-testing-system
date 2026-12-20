"""Hostile and boundary tests for the deterministic M3b comparison boundary."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from adversarial_testing.campaign.models import (
    UINT64_MAX,
    canonical_bytes,
    canonical_digest,
)
from adversarial_testing.tci.comparison import (
    DEFAULT_HARD_QUALITY_METRICS,
    MAX_DOCUMENT_BYTES,
    MAX_OBJECTIVE_TEXT_CHARS,
    MAX_WORKLOAD_ITEMS,
    MIN_OBJECTIVE_TEXT_CHARS,
    WORKLOAD_ID,
    Arm,
    ArmSummary,
    ArmTrial,
    ComparisonDisposition,
    ComparisonError,
    ComparisonGate,
    ComparisonReport,
    ComparisonWorkload,
    PairingIncomparable,
    ResourceUse,
    SignedRational,
    WorkloadItem,
    compare_arms,
    default_gate,
    parse_document,
    parse_workload_bytes,
)
from adversarial_testing.tci.evaluation import (
    EvaluationTrial,
    Metric,
    RegisteredProperty,
    TCIEvaluationError,
    evaluate_admission_trials,
)
from adversarial_testing.tci.planning import AdmissionRejectionCode

ROOT = Path(__file__).resolve().parents[2]
WORKLOAD_PATH = ROOT / "catalogs/tci/m3b-comparison-workload.v1.json"
WORKLOAD_BYTES = WORKLOAD_PATH.read_bytes()
WORKLOAD = parse_workload_bytes(WORKLOAD_BYTES)
SINGLE_WORKLOAD = replace(WORKLOAD, items=WORKLOAD.items[:1])
TWO_WORKLOAD = replace(WORKLOAD, items=WORKLOAD.items[:2])
PROPERTIES = (
    RegisteredProperty("tci-normal-completion", "tci.normal_completion"),
    RegisteredProperty("tci-sender-minimum-boundary", "tci.sender_interval"),
)


def digest(label: str) -> str:
    return canonical_digest({"label": label})


def evaluation(label: str, *, admitted: bool = True, prop_index: int = 0) -> EvaluationTrial:
    index = PROPERTIES[prop_index % len(PROPERTIES)]
    if not admitted:
        return EvaluationTrial(
            selection_digest=digest(f"selection-{label}"),
            scenario_id=None,
            property_id=None,
            rejection_code=AdmissionRejectionCode.SCENARIO_NOT_REGISTERED,
        )
    return EvaluationTrial(
        selection_digest=digest(f"selection-{label}"),
        scenario_id=index.scenario_id,
        property_id=index.property_id,
        admission_record_digest=digest(f"admission-{label}"),
    )


def trial(
    arm: Arm,
    item: WorkloadItem,
    *,
    admitted: bool = True,
    resource: tuple[int, int, int, int] = (1, 10, 5, 7),
    workload: ComparisonWorkload = SINGLE_WORKLOAD,
    **overrides: object,
) -> ArmTrial:
    label = f"{arm.value}-{item.item_id}"
    prop_index = workload.items.index(item)
    values: dict[str, object] = {
        "workload_digest": workload.digest,
        "item_id": item.item_id,
        "arm": arm,
        "model_identity": "local-model",
        "model_configuration_digest": digest("configuration"),
        "program_version": "v1",
        "program_digest": digest("program"),
        "prompt_digest": digest("prompt"),
        "seed": item.seed,
        "budget_digest": digest("budget"),
        "resource": ResourceUse(*resource),
        "trial": evaluation(label, admitted=admitted, prop_index=prop_index),
    }
    values.update(overrides)
    return ArmTrial(**values)  # type: ignore[arg-type]


def paired(**kwargs: object) -> tuple[ArmTrial, ...]:
    item = SINGLE_WORKLOAD.items[0]
    return (trial(Arm.HANDWRITTEN, item, **kwargs), trial(Arm.DSPY, item, **kwargs))


def compare(trials: tuple[ArmTrial, ...], gate: ComparisonGate | None = None) -> ComparisonReport:
    return compare_arms(SINGLE_WORKLOAD, PROPERTIES, trials, gate)


def test_committed_workload_is_closed_ordered_and_bounded() -> None:
    assert WORKLOAD.workload_id == WORKLOAD_ID
    assert len(WORKLOAD.items) == 8
    assert len({item.item_id for item in WORKLOAD.items}) == len(WORKLOAD.items)
    assert len({item.seed for item in WORKLOAD.items}) == len(WORKLOAD.items)
    for item in WORKLOAD.items:
        assert MIN_OBJECTIVE_TEXT_CHARS <= len(item.objective_text) <= MAX_OBJECTIVE_TEXT_CHARS


def test_committed_workload_is_canonical_and_digest_stable() -> None:
    assert WORKLOAD_BYTES.endswith(b"\n")
    body = WORKLOAD_BYTES[:-1]
    assert canonical_bytes(WORKLOAD.to_canonical()) == body
    assert json.loads(body) == json.loads(canonical_bytes(WORKLOAD.to_canonical()))
    assert WORKLOAD.digest == parse_workload_bytes(WORKLOAD_BYTES).digest


def test_workload_order_is_identity() -> None:
    reversed_workload = replace(WORKLOAD, items=tuple(reversed(WORKLOAD.items)))
    assert reversed_workload.digest != WORKLOAD.digest
    assert reversed_workload.item_digests[0] != WORKLOAD.item_digests[0]


def test_workload_parsing_is_independent_of_cwd_and_locale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LC_ALL", "fr_FR.UTF-8")
    assert parse_workload_bytes(WORKLOAD_BYTES).digest == WORKLOAD.digest


def test_workload_round_trips_through_canonical_mapping() -> None:
    restored = ComparisonWorkload.from_mapping(json.loads(canonical_bytes(WORKLOAD.to_canonical())))
    assert restored.digest == WORKLOAD.digest


def test_workload_rejects_unknown_and_missing_members() -> None:
    base = json.loads(canonical_bytes(WORKLOAD.to_canonical()))
    extra = {**base, "extra": 1}
    with pytest.raises(ComparisonError):
        ComparisonWorkload.from_mapping(extra)
    missing = {key: value for key, value in base.items() if key != "workload_id"}
    with pytest.raises(ComparisonError):
        ComparisonWorkload.from_mapping(missing)
    with pytest.raises(ComparisonError):
        ComparisonWorkload.from_mapping({**base, "version": "9.9"})
    with pytest.raises(ComparisonError):
        ComparisonWorkload.from_mapping({**base, "workload_id": "other"})


def test_workload_rejects_duplicate_and_unbounded_collections() -> None:
    item = WORKLOAD.items[0].to_canonical()
    with pytest.raises(ComparisonError):
        ComparisonWorkload(WORKLOAD.version, WORKLOAD_ID, (WORKLOAD.items[0], WORKLOAD.items[0]))
    with pytest.raises(ComparisonError):
        ComparisonWorkload(WORKLOAD.version, WORKLOAD_ID, ())
    oversized = tuple(
        WorkloadItem(f"item-{index}", "an objective text long enough to pass", index + 1)
        for index in range(MAX_WORKLOAD_ITEMS + 1)
    )
    with pytest.raises(ComparisonError):
        ComparisonWorkload(WORKLOAD.version, WORKLOAD_ID, oversized)
    assert item["seed"] == WORKLOAD.items[0].seed


@pytest.mark.parametrize(
    "mutation",
    [
        {"item_id": "bad id"},
        {"item_id": ""},
        {"seed": True},
        {"seed": -1},
        {"seed": UINT64_MAX + 1},
        {"objective_text": "too short"},
        {"objective_text": "x" * (MAX_OBJECTIVE_TEXT_CHARS + 1)},
        {"objective_text": "  padded objective text that is bounded  "},
        {"objective_text": "double  space inside objective text"},
        {"objective_text": "non-ascii objective text with é inside it"},
        {"objective_text": "tab\tinside objective text value here"},
        {"objective_text": "the expected selection is scenario one"},
        {"objective_text": "an oracle label is attached to this item"},
        {"objective_text": "score and finding and credential tokens here"},
        {"objective_text": "a local path such as /tmp/x appears here"},
    ],
)
def test_workload_item_rejects_malformed_records(mutation: dict[str, object]) -> None:
    values = {**WORKLOAD.items[0].to_canonical(), **mutation}
    with pytest.raises((ComparisonError, TypeError, ValueError)):
        WorkloadItem(**values)  # type: ignore[arg-type]


def test_workload_item_rejects_extra_members() -> None:
    with pytest.raises(ComparisonError):
        WorkloadItem.from_mapping({**WORKLOAD.items[0].to_canonical(), "expected": "x"})


def test_document_parser_rejects_duplicate_keys_and_non_canonical_numbers() -> None:
    duplicated = b'{"version": "1.0", "version": "1.0", "a": 1}'
    with pytest.raises(ComparisonError):
        parse_document(duplicated)
    for bad in (b'{"a": NaN}', b'{"a": Infinity}', b'{"a": 1.5}', b"not json", b"[]", b""):
        with pytest.raises(ComparisonError):
            parse_document(bad)


def test_document_parser_rejects_unbounded_documents() -> None:
    with pytest.raises(ComparisonError):
        parse_document(b'{"a": "' + b"x" * MAX_DOCUMENT_BYTES + b'"}')
    with pytest.raises(ComparisonError):
        parse_document(b'{"a": ' + b"[" * 40 + b"]" * 40 + b"}")
    with pytest.raises(ComparisonError):
        parse_document(b'{"a": ' + b"[" * 300 + b"]" * 300 + b"}")
    with pytest.raises(ComparisonError):
        parse_document(b'{"a": ' + b"9" * 400 + b"}")
    with pytest.raises(ComparisonError):
        parse_document(b"\xff\xfe\x00")


def test_committed_workload_carries_no_oracle_or_authority_content() -> None:
    text = WORKLOAD_BYTES.decode("utf-8").lower()
    for token in (
        "expected",
        "oracle",
        "ground_truth",
        "label",
        "finding",
        "credential",
        "password",
        "secret",
        "api_key",
        "http",
        "/",
        "\\",
        "executable",
        "target",
        "mutation",
        "request",
        "score",
        "correct",
        "answer",
    ):
        assert token not in text
    assert WORKLOAD.digest == "f4e00224e3bab1b4d4f3d215ae30b183f41116bfaabbaad52db4684dbe26b689"


def test_arm_trial_is_closed_and_binds_every_identity() -> None:
    item = SINGLE_WORKLOAD.items[0]
    sample = trial(Arm.HANDWRITTEN, item)
    restored = ArmTrial.from_mapping(json.loads(canonical_bytes(sample.to_canonical())))
    assert restored.to_canonical() == sample.to_canonical()
    assert restored.trial.selection_digest == sample.trial.selection_digest
    assert sample.selection_digest == sample.trial.selection_digest
    assert sample.admitted is True


def test_arm_trial_rejects_unknown_members_and_labels() -> None:
    item = SINGLE_WORKLOAD.items[0]
    payload = json.loads(canonical_bytes(trial(Arm.HANDWRITTEN, item).to_canonical()))
    with pytest.raises(ComparisonError):
        ArmTrial.from_mapping({**payload, "model_text": "private model output"})
    with pytest.raises(ComparisonError):
        ArmTrial.from_mapping({key: value for key, value in payload.items() if key != "seed"})
    with pytest.raises(ComparisonError):
        ArmTrial.from_mapping({**payload, "arm": "optimized"})
    with pytest.raises((ComparisonError, TCIEvaluationError)):
        ArmTrial.from_mapping({**payload, "trial": {**payload["trial"], "rejection_code": "nope"}})


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("model_identity", "bad identity"),
        ("model_configuration_digest", "abc"),
        ("program_digest", "ABCDEF"),
        ("prompt_digest", ""),
        ("budget_digest", "z" * 64),
        ("workload_digest", "0" * 63),
        ("seed", True),
        ("seed", -1),
        ("item_id", "unknown item"),
    ],
)
def test_arm_trial_rejects_mixed_or_malformed_identities(field: str, value: object) -> None:
    item = SINGLE_WORKLOAD.items[0]
    with pytest.raises((ComparisonError, TypeError, ValueError)):
        trial(Arm.DSPY, item, **{field: value})


@pytest.mark.parametrize(
    "resource",
    [
        (True, 1, 1, 1),
        (1, -1, 1, 1),
        (1, 1, UINT64_MAX + 1, 1),
        (1, 1, 1, 1.5),
        (1, 1, 1, "7"),
    ],
)
def test_resource_use_rejects_non_integer_and_out_of_range_counts(
    resource: tuple[object, ...],
) -> None:
    with pytest.raises((ComparisonError, TypeError, ValueError)):
        ResourceUse(*resource)  # type: ignore[arg-type]
    with pytest.raises(ComparisonError):
        ResourceUse.from_mapping(
            {"calls": 1, "input_tokens": 1, "output_tokens": 1, "elapsed_ms": 1, "cost": 0}
        )


def test_arm_trial_rejects_admission_records_detached_from_registered_identity() -> None:
    item = SINGLE_WORKLOAD.items[0]
    detached = EvaluationTrial(
        selection_digest=digest("detached"),
        scenario_id="tci-not-registered",
        property_id="tci.not_registered",
        admission_record_digest=digest("detached-record"),
    )
    bound = trial(Arm.DSPY, item, trial=detached)
    with pytest.raises((ComparisonError, TCIEvaluationError)):
        compare((trial(Arm.HANDWRITTEN, item), bound))
    unregistered = replace(bound, trial=evaluation("unregistered", admitted=False))
    assert compare((trial(Arm.HANDWRITTEN, item), unregistered)).disposition is not None


def test_evaluation_trial_rejects_mixed_outcomes() -> None:
    with pytest.raises(TCIEvaluationError):
        EvaluationTrial(
            selection_digest=digest("mixed"),
            scenario_id=None,
            property_id=None,
            admission_record_digest=digest("record"),
            rejection_code=AdmissionRejectionCode.REQUEST_REJECTED,
        )
    with pytest.raises(TCIEvaluationError):
        EvaluationTrial(selection_digest=digest("none"), scenario_id=None, property_id=None)


def gate(**overrides: object) -> ComparisonGate:
    values: dict[str, object] = {
        "version": "1.0",
        "hard_quality_metrics": DEFAULT_HARD_QUALITY_METRICS,
        "minimum_quality_advantage": SignedRational(0, 1),
        "minimum_resource_reduction": 1,
    }
    values.update(overrides)
    return ComparisonGate(**values)  # type: ignore[arg-type]


def test_gate_is_closed_bounded_and_rejects_unknown_metrics() -> None:
    declared = default_gate()
    assert declared.digest == default_gate().digest
    assert declared.hard_quality_metrics == DEFAULT_HARD_QUALITY_METRICS
    restored = ComparisonGate.from_mapping(json.loads(canonical_bytes(declared.to_canonical())))
    assert restored.digest == declared.digest
    with pytest.raises(ComparisonError):
        ComparisonGate.from_mapping({**declared.to_canonical(), "minimum_latency": 1})
    with pytest.raises(ComparisonError):
        ComparisonGate.from_mapping({**declared.to_canonical(), "minimum_quality_advantage": 1})
    with pytest.raises(ComparisonError):
        gate(version="9.9")
    with pytest.raises(ComparisonError):
        gate(hard_quality_metrics=("total_elapsed_ms",))
    with pytest.raises(ComparisonError):
        gate(hard_quality_metrics=("admission_yield", "admission_yield"))
    with pytest.raises((ComparisonError, ValueError)):
        gate(minimum_quality_advantage=SignedRational(-1, 4))
    with pytest.raises((ComparisonError, TypeError)):
        gate(minimum_quality_advantage=1)
    with pytest.raises((ComparisonError, ValueError)):
        gate(minimum_resource_reduction=-1)
    with pytest.raises((ComparisonError, TypeError)):
        gate(minimum_resource_reduction=True)


def test_signed_rational_uses_exact_integer_ordering() -> None:
    assert SignedRational(4, 8) == SignedRational(1, 2)
    with pytest.raises((ComparisonError, ValueError)):
        SignedRational(-2, -8)
    assert SignedRational(0, 5).is_zero
    assert SignedRational(1, 4).is_positive
    assert SignedRational(1, 3) < SignedRational(3, 8)
    assert SignedRational(1, 3) > SignedRational(32767, 98303)
    near, tenth = (
        SignedRational(10_000_000_000_000_001, 100_000_000_000_000_001),
        SignedRational(1, 10),
    )
    assert near > tenth
    assert 10_000_000_000_000_001 / 100_000_000_000_000_001 == 1 / 10
    assert not (SignedRational(1, 3) < SignedRational(3, 9))
    assert SignedRational(1, 3) <= SignedRational(3, 9)
    assert SignedRational(1, 3) >= SignedRational(3, 9)
    assert SignedRational(2, 3) > SignedRational(3, 9)
    with pytest.raises(ComparisonError):
        SignedRational(1, 0)
    with pytest.raises((ComparisonError, TypeError)):
        SignedRational(0.5, 1)
    assert SignedRational(1, 3).to_canonical() == SignedRational(3, 9).to_canonical()
    assert SignedRational.from_mapping({"numerator": 2, "denominator": 4}) == SignedRational(1, 2)


def full_pair(
    *,
    handwritten_admitted: bool = True,
    dspy_admitted: bool = True,
    handwritten_resource: tuple[int, int, int, int] = (2, 20, 10, 100),
    dspy_resource: tuple[int, int, int, int] = (2, 20, 10, 100),
) -> tuple[ArmTrial, ...]:
    item = SINGLE_WORKLOAD.items[0]
    return (
        trial(
            Arm.HANDWRITTEN,
            item,
            admitted=handwritten_admitted,
            resource=handwritten_resource,
        ),
        trial(
            Arm.DSPY,
            item,
            admitted=dspy_admitted,
            resource=dspy_resource,
        ),
    )


def compare_full(trials: tuple[ArmTrial, ...], declared: ComparisonGate) -> ComparisonReport:
    return compare_arms(SINGLE_WORKLOAD, PROPERTIES, trials, declared)


def test_identical_arms_tie_with_exact_metrics_and_zero_deltas() -> None:
    report = compare(full_pair())
    assert report.disposition is ComparisonDisposition.TIED
    assert report.reason == ""
    assert report.trial_count == 1
    for summary in (report.handwritten, report.dspy):
        assert summary.trial_count == 1
        assert summary.admitted_count == 1
        assert summary.evaluation.admission_yield == Metric(1, 1)
        assert summary.evaluation.registered_property_coverage == Metric(1, 2)
        assert summary.evaluation.invalid_selection_burden == Metric(0, 1)
        assert summary.total_elapsed_ms == 100
        assert summary.maximum_elapsed_ms == 100
    assert all(delta.is_zero for delta in report.quality_deltas.values())
    assert all(delta == 0 for delta in report.resource_deltas.values())
    assert report.hard_quality_regressions == ()
    assert report.hard_quality_improvements == ()


def test_report_reuses_evaluation_metrics_without_recomputing_them() -> None:
    trials = full_pair(dspy_admitted=False)
    dspy_trials = tuple(item.trial for item in trials if item.arm is Arm.DSPY)
    report = compare(trials)
    assert report.dspy.evaluation == evaluate_admission_trials(dspy_trials, PROPERTIES)
    assert report.dspy.evaluation.admission_yield == Metric(0, 1)
    assert report.quality_deltas["admission_yield"] == SignedRational(-1, 1)
    assert report.quality_deltas["invalid_selection_burden"] == SignedRational(-1, 1)
    assert report.disposition is ComparisonDisposition.INSUFFICIENT
    assert report.reason == "no_admission"


def test_both_arms_without_admission_are_insufficient() -> None:
    report = compare(full_pair(handwritten_admitted=False, dspy_admitted=False))
    assert report.disposition is ComparisonDisposition.INSUFFICIENT
    assert report.reason == "no_admission"
    assert report.handwritten.admitted_count == 0
    assert report.dspy.admitted_count == 0


def test_resource_savings_alone_never_name_dspy_better() -> None:
    report = compare(full_pair(dspy_resource=(1, 1, 1, 1)))
    assert report.disposition is ComparisonDisposition.INSUFFICIENT
    assert report.reason == "gate_not_satisfied"
    assert report.resource_deltas["total_elapsed_ms"] < 0
    assert report.resource_deltas["maximum_calls"] < 0
    assert all(delta.is_zero for delta in report.quality_deltas.values())


def test_quality_improvement_with_resource_reduction_names_dspy_better() -> None:
    first, second = TWO_WORKLOAD.items
    trials = (
        trial(Arm.HANDWRITTEN, first, resource=(3, 30, 15, 150), workload=TWO_WORKLOAD),
        trial(
            Arm.HANDWRITTEN,
            second,
            admitted=False,
            resource=(3, 30, 15, 150),
            workload=TWO_WORKLOAD,
        ),
        trial(Arm.DSPY, first, resource=(1, 1, 1, 1), workload=TWO_WORKLOAD),
        trial(Arm.DSPY, second, resource=(1, 1, 1, 1), workload=TWO_WORKLOAD),
    )
    report = compare_arms(TWO_WORKLOAD, PROPERTIES, trials)
    assert report.disposition is ComparisonDisposition.DSPY_BETTER
    assert report.reason == ""
    assert "admission_yield" in report.hard_quality_improvements
    assert report.hard_quality_regressions == ()
    assert report.quality_deltas["admission_yield"] == SignedRational(1, 2)
    assert report.resource_deltas["total_elapsed_ms"] < 0
    assert report.resource_deltas["maximum_calls"] < 0


def test_hard_quality_regression_blocks_dspy_better_despite_savings() -> None:
    first, second = TWO_WORKLOAD.items
    trials = (
        trial(Arm.HANDWRITTEN, first, resource=(3, 30, 15, 150), workload=TWO_WORKLOAD),
        trial(Arm.HANDWRITTEN, second, resource=(3, 30, 15, 150), workload=TWO_WORKLOAD),
        trial(Arm.DSPY, first, resource=(1, 1, 1, 1), workload=TWO_WORKLOAD),
        trial(
            Arm.DSPY,
            second,
            admitted=False,
            resource=(1, 1, 1, 1),
            workload=TWO_WORKLOAD,
        ),
    )
    report = compare_arms(TWO_WORKLOAD, PROPERTIES, trials)
    assert report.disposition is ComparisonDisposition.INSUFFICIENT
    assert report.reason == "hard_quality_regression"
    assert "admission_yield" in report.hard_quality_regressions
    assert report.resource_deltas["total_elapsed_ms"] < 0


def test_non_hard_metric_regression_does_not_block_a_gate_success() -> None:
    first, second = TWO_WORKLOAD.items
    trials = (
        trial(Arm.HANDWRITTEN, first, resource=(3, 30, 15, 150), workload=TWO_WORKLOAD),
        trial(
            Arm.HANDWRITTEN,
            second,
            admitted=False,
            resource=(3, 30, 15, 150),
            workload=TWO_WORKLOAD,
        ),
        trial(Arm.DSPY, first, resource=(1, 1, 1, 1), workload=TWO_WORKLOAD),
        trial(Arm.DSPY, second, resource=(1, 1, 1, 1), workload=TWO_WORKLOAD),
    )
    report = compare_arms(TWO_WORKLOAD, PROPERTIES, trials)
    assert report.quality_deltas["human_review_burden"] < SignedRational(0, 1)
    assert "human_review_burden" not in report.hard_quality_regressions
    assert "human_review_burden" not in report.hard_quality_improvements
    assert report.disposition is ComparisonDisposition.DSPY_BETTER


def test_gate_thresholds_are_exact_rationals() -> None:
    first, second = TWO_WORKLOAD.items
    trials = (
        trial(Arm.HANDWRITTEN, first, resource=(3, 30, 15, 150), workload=TWO_WORKLOAD),
        trial(
            Arm.HANDWRITTEN,
            second,
            admitted=False,
            resource=(3, 30, 15, 150),
            workload=TWO_WORKLOAD,
        ),
        trial(Arm.DSPY, first, resource=(1, 1, 1, 1), workload=TWO_WORKLOAD),
        trial(Arm.DSPY, second, resource=(1, 1, 1, 1), workload=TWO_WORKLOAD),
    )
    strict = gate(minimum_quality_advantage=SignedRational(1, 2))
    blocked = compare_arms(TWO_WORKLOAD, PROPERTIES, trials, strict)
    assert blocked.disposition is ComparisonDisposition.INSUFFICIENT
    assert blocked.reason == "gate_not_satisfied"
    assert blocked.gate_digest == strict.digest
    lenient = gate(minimum_quality_advantage=SignedRational(1, 4))
    assert compare_arms(TWO_WORKLOAD, PROPERTIES, trials, lenient).disposition is (
        ComparisonDisposition.DSPY_BETTER
    )
    assert (
        compare_arms(
            TWO_WORKLOAD, PROPERTIES, trials, gate(minimum_resource_reduction=2)
        ).disposition
        is ComparisonDisposition.INSUFFICIENT
    )


def test_handwritten_better_requires_hard_regression_and_savings() -> None:
    first, second = TWO_WORKLOAD.items
    trials = (
        trial(Arm.HANDWRITTEN, first, resource=(1, 1, 1, 1), workload=TWO_WORKLOAD),
        trial(Arm.HANDWRITTEN, second, resource=(1, 1, 1, 1), workload=TWO_WORKLOAD),
        trial(Arm.DSPY, first, resource=(3, 30, 15, 150), workload=TWO_WORKLOAD),
        trial(
            Arm.DSPY,
            second,
            admitted=False,
            resource=(3, 30, 15, 150),
            workload=TWO_WORKLOAD,
        ),
    )
    report = compare_arms(TWO_WORKLOAD, PROPERTIES, trials)
    assert report.disposition is ComparisonDisposition.HANDWRITTEN_BETTER
    assert report.reason == ""
    assert "admission_yield" in report.hard_quality_regressions
    savings_only = compare(full_pair(handwritten_resource=(1, 1, 1, 1)))
    assert savings_only.disposition is ComparisonDisposition.INSUFFICIENT
    assert savings_only.reason == "gate_not_satisfied"


def test_identical_input_in_any_order_produces_a_byte_identical_report() -> None:
    first, second = TWO_WORKLOAD.items
    trials = (
        trial(Arm.HANDWRITTEN, first, resource=(2, 20, 10, 100), workload=TWO_WORKLOAD),
        trial(Arm.HANDWRITTEN, second, resource=(3, 30, 15, 150), workload=TWO_WORKLOAD),
        trial(Arm.DSPY, first, resource=(2, 20, 10, 100), workload=TWO_WORKLOAD),
        trial(Arm.DSPY, second, resource=(3, 30, 15, 150), workload=TWO_WORKLOAD),
    )
    forward = compare_arms(TWO_WORKLOAD, PROPERTIES, trials)
    backward = compare_arms(TWO_WORKLOAD, PROPERTIES, tuple(reversed(trials)))
    shuffled = compare_arms(TWO_WORKLOAD, PROPERTIES, (trials[2], trials[0], trials[3], trials[1]))
    assert canonical_bytes(backward.to_canonical()) == canonical_bytes(forward.to_canonical())
    assert shuffled.digest == forward.digest
    assert forward.digest == forward.digest


def test_missing_duplicate_and_unpaired_trials_fail_closed() -> None:
    first, _second = TWO_WORKLOAD.items
    complete = (
        trial(Arm.HANDWRITTEN, first, workload=TWO_WORKLOAD),
        trial(Arm.DSPY, first, workload=TWO_WORKLOAD),
    )
    with pytest.raises(PairingIncomparable):
        compare_arms(TWO_WORKLOAD, PROPERTIES, complete)
    with pytest.raises(PairingIncomparable):
        compare_arms(TWO_WORKLOAD, PROPERTIES, complete[:1])
    with pytest.raises(ComparisonError):
        compare_arms(TWO_WORKLOAD, PROPERTIES, (*complete, complete[1]))
    with pytest.raises(PairingIncomparable):
        compare_arms(TWO_WORKLOAD, PROPERTIES, complete)
    assert PairingIncomparable("seed_identity").disposition is (
        ComparisonDisposition.NOT_COMPARABLE
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("model_identity", "other-model"),
        ("model_configuration_digest", "b" * 64),
        ("budget_digest", "e" * 64),
    ],
)
def test_cross_identity_pairs_are_not_comparable(field: str, value: str) -> None:
    item = SINGLE_WORKLOAD.items[0]
    dspy = replace(trial(Arm.DSPY, item), **{field: value})
    with pytest.raises(PairingIncomparable):
        compare((trial(Arm.HANDWRITTEN, item), dspy))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("program_version", "v2"),
        ("program_digest", "c" * 64),
        ("prompt_digest", "d" * 64),
    ],
)
def test_arm_specific_program_and_prompt_identities_remain_comparable(
    field: str, value: str
) -> None:
    item = SINGLE_WORKLOAD.items[0]
    dspy = replace(trial(Arm.DSPY, item), **{field: value})
    assert getattr(dspy, field) == value
    report = compare((trial(Arm.HANDWRITTEN, item), dspy))
    assert report.disposition is ComparisonDisposition.TIED
    assert report.workload_digest == SINGLE_WORKLOAD.digest


def test_cross_seed_budget_workload_and_unknown_item_pairs_fail_closed() -> None:
    item = SINGLE_WORKLOAD.items[0]
    with pytest.raises(PairingIncomparable):
        compare((trial(Arm.HANDWRITTEN, item), trial(Arm.DSPY, item, seed=item.seed + 1)))
    with pytest.raises(PairingIncomparable):
        compare(
            (
                trial(Arm.HANDWRITTEN, item),
                trial(Arm.DSPY, item, workload=TWO_WORKLOAD),
            )
        )
    with pytest.raises(PairingIncomparable):
        compare((trial(Arm.HANDWRITTEN, item), trial(Arm.DSPY, item, item_id="m3b-unknown-item")))


def test_reused_selection_identity_fails_closed() -> None:
    item = SINGLE_WORKLOAD.items[0]
    shared = evaluation("reused")
    with pytest.raises(ComparisonError):
        compare(
            (
                replace(trial(Arm.HANDWRITTEN, item), trial=shared),
                replace(trial(Arm.DSPY, item), trial=shared),
            )
        )


def test_duplicate_registered_properties_fail_closed() -> None:
    item = SINGLE_WORKLOAD.items[0]
    with pytest.raises(ComparisonError):
        compare_arms(
            SINGLE_WORKLOAD,
            (PROPERTIES[0], PROPERTIES[0]),
            (trial(Arm.HANDWRITTEN, item), trial(Arm.DSPY, item)),
        )


def test_report_round_trips_and_rejects_mixed_members() -> None:
    report = compare(full_pair())
    payload = json.loads(canonical_bytes(report.to_canonical()))
    restored = ComparisonReport.from_mapping(payload)
    assert restored.digest == report.digest
    assert canonical_bytes(restored.to_canonical()) == canonical_bytes(payload)
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping({**payload, "winner": "dspy"})
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping({key: v for key, v in payload.items() if key != "dspy"})
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping({**payload, "disposition": "optimized_is_better"})
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping(
            {**payload, "resource_deltas": {**payload["resource_deltas"], "cost": 1}}
        )
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping({**payload, "reason": "invented_reason"})
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping({**payload, "version": "9.9"})


def test_report_rejects_inconsistent_summaries_and_directions() -> None:
    report = compare(full_pair())
    payload = json.loads(canonical_bytes(report.to_canonical()))
    for disposition in ("dspy_better", "handwritten_better"):
        with pytest.raises(ComparisonError):
            ComparisonReport.from_mapping({**payload, "disposition": disposition})
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping({**payload, "trial_count": 2})
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping({**payload, "hard_quality_regressions": ["admission_yield"]})
    summary = dict(payload["dspy"])
    summary["admitted_count"] = 0
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping({**payload, "dspy": summary})
    deltas = dict(payload["resource_deltas"])
    deltas["total_calls"] = 5
    with pytest.raises(ComparisonError):
        ComparisonReport.from_mapping({**payload, "resource_deltas": deltas})


def test_arm_summary_rejects_non_integer_and_unknown_members() -> None:
    summary = compare(full_pair()).handwritten
    payload = json.loads(canonical_bytes(summary.to_canonical()))
    assert ArmSummary.from_mapping(payload).to_canonical() == summary.to_canonical()
    with pytest.raises(ComparisonError):
        ArmSummary.from_mapping({**payload, "cache_hits": 0})
    with pytest.raises((ComparisonError, TypeError)):
        ArmSummary.from_mapping({**payload, "total_calls": "100"})
    with pytest.raises(ComparisonError):
        ArmSummary.from_mapping({**payload, "arm": "optimized"})
    with pytest.raises(ComparisonError):
        ArmSummary.from_mapping({key: v for key, v in payload.items() if key != "evaluation"})


def test_compare_arms_rejects_foreign_argument_types() -> None:
    item = SINGLE_WORKLOAD.items[0]
    pair = (trial(Arm.HANDWRITTEN, item), trial(Arm.DSPY, item))
    with pytest.raises(TypeError):
        compare_arms(object(), PROPERTIES, pair)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        compare_arms(SINGLE_WORKLOAD, PROPERTIES, (pair[0], "not-a-trial"))  # type: ignore[comparison-overlap]
    with pytest.raises(TypeError):
        compare_arms(SINGLE_WORKLOAD, ("not-a-property",), pair)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        compare_arms(SINGLE_WORKLOAD, PROPERTIES, pair, "gate")  # type: ignore[arg-type]
    with pytest.raises(ComparisonError):
        compare_arms(SINGLE_WORKLOAD, PROPERTIES, ())
