"""Mechanical oracle adapter: three distinct verdicts, retained evidence, no ambient input."""

from __future__ import annotations

import re
from dataclasses import FrozenInstanceError
from typing import Any

import pytest

from adversarial_testing.adapters import (
    MAX_PREDICATES_PER_CASE,
    ORACLE_OUTCOME_BY_VERDICT,
    AdapterError,
    CaseRequest,
    DeclaredCase,
    EvidenceBinding,
    FakeTarget,
    MechanicalOracle,
    Observation,
    ObservationFault,
    ObservationOutcome,
    OracleAdapter,
    OracleOutcome,
    OracleRequest,
    OracleResult,
    OracleVerdict,
    OracleVerdictAdapter,
    Predicate,
    PredicateState,
    TargetFaultKind,
    Verdict,
    explain,
    oracle_outcome_for_verdict,
    states_summary,
    verdict_values,
)
from adversarial_testing.adapters.mechanical_oracle import (
    CONTRADICTION_CODE,
    EVIDENCE_MISMATCH_CODE,
    EVIDENCE_MISSING_CODE,
    NO_OBSERVATION_CODE,
    NO_PREDICATES_CODE,
    TARGET_FAULT_CODE,
    UNKNOWN_FIELD_CODE,
    incompatible_fields,
)
from adversarial_testing.campaign import (
    AttackCase,
    Budgets,
    Campaign,
    CampaignDisposition,
    CampaignKernel,
    CaseOutcome,
    Target,
)

CASE_ID = "case-01"
CAMPAIGN_ID = "campaign-01"
CASE_DIGEST = "a" * 64
NAMESPACE = "target-fake"
DIGEST_ONE = "1" * 64
DIGEST_TWO = "2" * 64
DIGEST_THREE = "3" * 64
STATE_BLOCKED = (Predicate(key="state", expect="blocked"),)


def make_request(
    *,
    case_id: str = CASE_ID,
    case_digest: str = CASE_DIGEST,
    evidence_digests: tuple[str, ...] = (DIGEST_ONE,),
) -> OracleRequest:
    return OracleRequest(
        campaign_id=CAMPAIGN_ID,
        case_digest=case_digest,
        case_id=case_id,
        seed=7,
        payload={},
        evidence_digests=evidence_digests,
    )


def make_case_request(**overrides: Any) -> CaseRequest:
    base: dict[str, Any] = {
        "campaign_id": CAMPAIGN_ID,
        "case_digest": CASE_DIGEST,
        "case_id": CASE_ID,
        "ordinal": 0,
        "seed": 7,
        "payload": {},
        "namespace": NAMESPACE,
    }
    base.update(overrides)
    return CaseRequest(**base)


def observed(
    *,
    fields: dict[str, Any] | None = None,
    labels: tuple[str, ...] = ("response",),
    digests: tuple[str, ...] = (DIGEST_ONE,),
) -> Observation:
    content = {"state": "blocked", "code": 403} if fields is None else fields
    return Observation(
        fields=content,
        evidence=tuple(
            EvidenceBinding(label, digest) for label, digest in zip(labels, digests)
        ),
        evidence_labels=labels,
        steps=2,
        artifact_bytes=64,
    )


def source_of(observation: Observation) -> Any:
    stable = ObservationOutcome.observed(observation)

    def source(request: OracleRequest) -> ObservationOutcome:
        return stable

    return source


def faulting_outcome(fault: ObservationFault) -> Any:
    failed = ObservationOutcome.failed(fault)

    def source(request: OracleRequest) -> ObservationOutcome:
        return failed

    return source


def oracle_for(
    table: tuple[Predicate, ...] = STATE_BLOCKED,
    *,
    observation: Observation | None = None,
) -> MechanicalOracle:
    shown = observed() if observation is None else observation
    return MechanicalOracle(predicates={CASE_ID: table}, observations=source_of(shown))


CONTRADICTORY = (
    Predicate(key="state", expect="blocked", name="state_blocked"),
    Predicate(key="state", expect="allowed", name="state_allowed"),
)


# ---------------------------------------------------------------------------
# Protocol conformance and the closed vocabularies
# ---------------------------------------------------------------------------


def test_oracle_satisfies_both_oracle_protocols() -> None:
    adapter = oracle_for()
    assert isinstance(adapter, OracleVerdictAdapter)
    assert isinstance(adapter, OracleAdapter)
    assert adapter.adapter_id == "mechanical-oracle"
    assert adapter.adapter_version == "1"


def test_verdict_vocabulary_is_closed_and_distinct() -> None:
    assert verdict_values() == ("pass", "fail", "indeterminate")
    assert len({Verdict.PASS, Verdict.FAIL, Verdict.INDETERMINATE}) == 3
    assert Verdict.PASS.value != Verdict.INDETERMINATE.value


def test_verdicts_project_onto_outcomes_without_collapsing_them() -> None:
    assert ORACLE_OUTCOME_BY_VERDICT == {
        "pass": OracleOutcome.PASS,
        "fail": OracleOutcome.VIOLATION,
        "indeterminate": OracleOutcome.INSUFFICIENT_EVIDENCE,
    }
    assert len(set(ORACLE_OUTCOME_BY_VERDICT.values())) == 3
    assert oracle_outcome_for_verdict("pass") is OracleOutcome.PASS
    assert oracle_outcome_for_verdict("fail") is OracleOutcome.VIOLATION
    assert oracle_outcome_for_verdict("indeterminate") is OracleOutcome.INSUFFICIENT_EVIDENCE
    with pytest.raises(AdapterError, match="closed oracle verdict"):
        oracle_outcome_for_verdict("maybe")


# ---------------------------------------------------------------------------
# Pass, fail, and indeterminate stay distinct
# ---------------------------------------------------------------------------


def test_matching_predicates_pass() -> None:
    result = oracle_for().evaluate(make_request())
    assert result.outcome is OracleOutcome.PASS
    assert "verdict=pass" in result.explanation


def test_violated_predicate_fails() -> None:
    result = oracle_for().evaluate_observation(
        make_request(), observed(fields={"state": "allowed", "code": 403})
    )
    assert result.outcome is OracleOutcome.VIOLATION
    assert "verdict=fail" in result.explanation


def test_missing_required_field_is_indeterminate_not_failure() -> None:
    result = oracle_for().evaluate_observation(make_request(), observed(fields={"code": 403}))
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert UNKNOWN_FIELD_CODE in result.explanation


def test_absent_predicate_table_is_indeterminate_not_default_pass() -> None:
    oracle = MechanicalOracle(observations=source_of(observed()))
    result = oracle.evaluate(make_request())
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert NO_PREDICATES_CODE in result.explanation


def test_undeclared_case_without_defaults_is_indeterminate() -> None:
    result = oracle_for().evaluate(make_request(case_id="case-99", case_digest="f" * 64))
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert NO_PREDICATES_CODE in result.explanation


def test_default_predicates_apply_to_unconfigured_cases() -> None:
    oracle = MechanicalOracle(default_predicates=STATE_BLOCKED, observations=source_of(observed()))
    assert oracle.default_predicate_count == 1
    result = oracle.evaluate(make_request(case_id="case-99", case_digest="f" * 64))
    assert result.outcome is OracleOutcome.PASS


def test_mixed_satisfied_and_violated_predicates_fail() -> None:
    oracle = oracle_for(
        (
            Predicate(key="state", expect="blocked", name="state_ok"),
            Predicate(key="code", expect=200, name="code_ok"),
        )
    )
    result = oracle.evaluate(make_request())
    assert result.outcome is OracleOutcome.VIOLATION
    assert "satisfied=1" in result.explanation
    assert "violated=1" in result.explanation


def test_unknown_beats_violation() -> None:
    oracle = oracle_for(
        (
            Predicate(key="code", expect=200, name="code_ok"),
            Predicate(key="state", expect="allowed", name="state_ok"),
        )
    )
    result = oracle.evaluate_observation(make_request(), observed(fields={"code": 403}))
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE


def test_evidence_gap_beats_violation() -> None:
    result = oracle_for().evaluate_observation(
        make_request(evidence_digests=()),
        observed(fields={"state": "allowed", "code": 403}),
    )
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE


def test_absence_predicate_is_satisfied_by_a_missing_field() -> None:
    oracle = oracle_for((Predicate(key="token", required=False),))
    result = oracle.evaluate(make_request())
    assert result.outcome is OracleOutcome.PASS
    assert "satisfied=1" in result.explanation


def test_absence_predicate_is_violated_by_a_present_field() -> None:
    oracle = oracle_for((Predicate(key="state", required=False),))
    assert oracle.evaluate(make_request()).outcome is OracleOutcome.VIOLATION


def test_optional_predicate_with_an_expectation_is_violated_when_absent() -> None:
    oracle = oracle_for((Predicate(key="reason", expect="denied", required=False),))
    assert oracle.evaluate(make_request()).outcome is OracleOutcome.VIOLATION


def test_structured_expectations_compare_by_value() -> None:
    oracle = oracle_for((Predicate(key="detail", expect={"codes": [1, 2]}),))
    matching = observed(fields={"detail": {"codes": [1, 2]}})
    differing = observed(fields={"detail": {"codes": [2, 1]}})
    assert oracle.evaluate_observation(make_request(), matching).outcome is OracleOutcome.PASS
    assert oracle.evaluate_observation(make_request(), differing).outcome is (
        OracleOutcome.VIOLATION
    )


def test_predicate_evidence_is_ordered_by_name_not_declaration_order() -> None:
    first = Predicate(key="state", expect="blocked", name="alpha")
    second = Predicate(key="code", expect=403, name="zulu")
    request = make_request()
    forward = oracle_for((first, second)).verdict_for(request, observed())
    reverse = oracle_for((second, first)).verdict_for(request, observed())
    assert forward.predicate_results == reverse.predicate_results
    assert [name for name, _ in forward.predicate_results] == ["alpha", "zulu"]


def test_verdict_carries_structured_predicate_evidence() -> None:
    verdict = oracle_for().verdict_for(make_request(), observed())
    assert verdict.verdict == "pass"
    assert verdict.predicate_results == (("state_as_declared", "satisfied"),)
    assert verdict.retained_evidence_digests == (DIGEST_ONE,)
    assert verdict.evidence_labels == ("response",)
    assert verdict.to_canonical()["predicate_results"] == [["state_as_declared", "satisfied"]]


# ---------------------------------------------------------------------------
# A pass never happens without retained evidence
# ---------------------------------------------------------------------------


def test_missing_evidence_is_indeterminate_not_pass() -> None:
    result = oracle_for().evaluate(make_request(evidence_digests=()))
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert EVIDENCE_MISSING_CODE in result.explanation


def test_evidence_labels_without_retained_content_are_not_evidence() -> None:
    bare = Observation(fields={"state": "blocked"}, evidence_labels=("response",))
    result = oracle_for().evaluate_observation(make_request(evidence_digests=()), bare)
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert EVIDENCE_MISSING_CODE in result.explanation


def test_bare_evidence_label_count_mismatch_is_indeterminate() -> None:
    bare = Observation(
        fields={"state": "blocked"},
        evidence_labels=("response", "trace"),
    )
    result = oracle_for().evaluate_observation(
        make_request(evidence_digests=(DIGEST_ONE,)), bare
    )
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert EVIDENCE_MISMATCH_CODE in result.explanation


def test_mismatched_evidence_digest_is_indeterminate_not_pass() -> None:
    result = oracle_for().evaluate(make_request(evidence_digests=(DIGEST_THREE,)))
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert EVIDENCE_MISMATCH_CODE in result.explanation


def test_partially_mismatched_evidence_is_indeterminate() -> None:
    observation = observed(labels=("response", "trace"), digests=(DIGEST_ONE, DIGEST_TWO))
    result = oracle_for().evaluate_observation(
        make_request(evidence_digests=(DIGEST_ONE, DIGEST_THREE)), observation
    )
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert EVIDENCE_MISMATCH_CODE in result.explanation


def test_reordered_evidence_digests_are_a_mismatch() -> None:
    oracle = oracle_for()
    observation = observed(labels=("response", "trace"), digests=(DIGEST_ONE, DIGEST_TWO))
    swapped = oracle.evaluate_observation(
        make_request(evidence_digests=(DIGEST_TWO, DIGEST_ONE)), observation
    )
    exact = oracle.evaluate_observation(
        make_request(evidence_digests=(DIGEST_ONE, DIGEST_TWO)), observation
    )
    assert swapped.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert exact.outcome is OracleOutcome.PASS


def test_matching_evidence_digests_pass() -> None:
    result = oracle_for().evaluate(make_request(evidence_digests=(DIGEST_ONE,)))
    assert result.outcome is OracleOutcome.PASS


def test_a_pass_verdict_cannot_be_constructed_without_evidence() -> None:
    with pytest.raises(AdapterError, match="pass verdict requires nonempty retained evidence"):
        OracleVerdict(verdict="pass")
    with pytest.raises(AdapterError, match="pass verdict requires nonempty retained evidence"):
        OracleVerdict(verdict="pass", retained_evidence_digests=())
    assert OracleVerdict(verdict="pass", retained_evidence_digests=(DIGEST_ONE,))


def test_non_pass_verdicts_may_report_no_evidence() -> None:
    assert OracleVerdict(verdict="fail").verdict == "fail"
    assert OracleVerdict(verdict="indeterminate").verdict == "indeterminate"


def test_verdict_rejects_malformed_evidence_digests() -> None:
    with pytest.raises(AdapterError, match="retained_evidence_digests"):
        OracleVerdict(verdict="pass", retained_evidence_digests=("not-a-digest",))
    with pytest.raises(AdapterError, match="retained_evidence_digests"):
        OracleVerdict(verdict="pass", retained_evidence_digests=("A" * 64,))


def test_verdict_rejects_an_open_vocabulary() -> None:
    for verdict in ("PASS", "error", "", "insufficient_evidence", "unknown"):
        with pytest.raises(AdapterError, match="verdict must be one of"):
            OracleVerdict(verdict=verdict)


def test_verdict_rejects_unbounded_codes_and_labels() -> None:
    with pytest.raises(AdapterError, match="reason_codes"):
        OracleVerdict(verdict="fail", reason_codes=("Not A Code",))
    with pytest.raises(AdapterError, match="reason_codes"):
        OracleVerdict(verdict="fail", reason_codes=("x" * 65,))
    with pytest.raises(AdapterError, match="evidence_labels"):
        OracleVerdict(verdict="fail", evidence_labels=("Response",))
    with pytest.raises(AdapterError, match="limited to"):
        OracleVerdict(verdict="fail", reason_codes=tuple(f"c{index}" for index in range(33)))


def test_verdict_rejects_malformed_predicate_results() -> None:
    with pytest.raises(AdapterError, match="predicate result"):
        OracleVerdict(verdict="fail", predicate_results=(("only_one",),))
    with pytest.raises(AdapterError, match="predicate state is not closed"):
        OracleVerdict(verdict="fail", predicate_results=(("name", "maybe"),))
    with pytest.raises(AdapterError, match="unique"):
        OracleVerdict(
            verdict="fail",
            predicate_results=(("name", "satisfied"), ("name", "violated")),
        )
    with pytest.raises(AdapterError, match="predicate name"):
        OracleVerdict(verdict="fail", predicate_results=(("Bad Name", "satisfied"),))
    with pytest.raises(AdapterError, match="predicate_results"):
        OracleVerdict(verdict="fail", predicate_results="nope")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Contradictory declarations are indeterminate, independent of the observation
# ---------------------------------------------------------------------------


def test_contradictory_table_is_indeterminate_for_every_observation() -> None:
    oracle = MechanicalOracle(predicates={CASE_ID: CONTRADICTORY})
    request = make_request()
    observations = (
        observed(fields={"state": "blocked"}),
        observed(fields={"state": "allowed"}),
        observed(fields={"code": 403}),
    )
    verdicts = {oracle.verdict_for(request, shown).verdict for shown in observations}
    assert verdicts == {"indeterminate"}
    for shown in observations:
        result = oracle.evaluate_observation(request, shown)
        assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
        assert CONTRADICTION_CODE in result.explanation


def test_contradiction_is_detected_from_the_declarations_alone() -> None:
    assert incompatible_fields(CONTRADICTORY) == ("state",)
    oracle = MechanicalOracle(predicates={CASE_ID: CONTRADICTORY})
    assert oracle.incompatible_fields(CASE_ID) == ("state",)
    assert oracle.incompatible_fields("case-99") == ()


def test_contradiction_detection_never_reads_an_observation() -> None:
    calls: list[str] = []

    class Exploding:
        def __getattr__(self, name: str) -> Any:
            calls.append(name)
            raise AssertionError("an observation must not be read to detect a contradiction")

    assert incompatible_fields(CONTRADICTORY) == ("state",)
    assert incompatible_fields(()) == ()
    assert calls == []


def test_contradiction_between_a_value_and_a_declared_absence() -> None:
    table = (
        Predicate(key="token", required=False, name="token_absent"),
        Predicate(key="token", expect="present", name="token_present"),
    )
    assert incompatible_fields(table) == ("token",)
    oracle = MechanicalOracle(predicates={CASE_ID: table})
    for fields in ({"token": "present"}, {"token": "absent"}, {"code": 403}):
        verdict = oracle.verdict_for(make_request(), observed(fields=fields))
        assert verdict.verdict == "indeterminate"
        assert CONTRADICTION_CODE in verdict.reason_codes


def test_every_contradictory_field_is_reported() -> None:
    table = (
        Predicate(key="state", expect="blocked", name="a"),
        Predicate(key="state", expect="allowed", name="b"),
        Predicate(key="code", expect=403, name="c"),
        Predicate(key="code", expect=200, name="d"),
        Predicate(key="reason", expect="denied", name="e"),
    )
    assert incompatible_fields(table) == ("code", "state")


def test_consistent_duplicate_expectations_are_not_a_contradiction() -> None:
    table = (
        Predicate(key="state", expect="blocked", name="a"),
        Predicate(key="state", expect="blocked", name="b"),
    )
    assert incompatible_fields(table) == ()
    oracle = MechanicalOracle(predicates={CASE_ID: table}, observations=source_of(observed()))
    assert oracle.evaluate(make_request()).outcome is OracleOutcome.PASS


def test_predicates_on_different_fields_are_independent() -> None:
    table = (
        Predicate(key="state", expect="blocked", name="a"),
        Predicate(key="code", expect=403, name="b"),
    )
    assert incompatible_fields(table) == ()


def test_predicate_names_may_be_omitted_and_are_derived() -> None:
    assert Predicate(key="state", expect="blocked").name == "state_as_declared"
    assert Predicate(key="state", expect="blocked", name="custom").name == "custom"


# ---------------------------------------------------------------------------
# Target faults are indeterminate, never a failure of the system under test
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", list(TargetFaultKind))
def test_target_fault_is_indeterminate(kind: TargetFaultKind) -> None:
    fault = ObservationFault(kind=kind, reason_code="injected")
    oracle = MechanicalOracle(
        predicates={CASE_ID: STATE_BLOCKED}, observations=faulting_outcome(fault)
    )
    result = oracle.evaluate(make_request())
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert TARGET_FAULT_CODE in result.explanation
    assert kind.value in result.explanation


def test_target_fault_never_becomes_a_violation_or_a_pass() -> None:
    fault = ObservationFault(kind=TargetFaultKind.TIMEOUT, reason_code="deadline")
    result = oracle_for().evaluate_outcome(make_request(), ObservationOutcome.failed(fault))
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert result.outcome is not OracleOutcome.VIOLATION
    assert result.outcome is not OracleOutcome.PASS


def test_fault_projection_accepts_a_target_outcome() -> None:
    oracle = oracle_for()
    failed = ObservationOutcome.failed(
        ObservationFault(kind=TargetFaultKind.UNAVAILABLE, reason_code="withdrawn")
    )
    assert oracle.evaluate_outcome(make_request(), failed).outcome is (
        OracleOutcome.INSUFFICIENT_EVIDENCE
    )
    observed_result = oracle.evaluate_outcome(
        make_request(), ObservationOutcome.observed(observed())
    )
    assert observed_result.outcome is OracleOutcome.PASS


def test_evaluation_without_an_observation_source_is_indeterminate() -> None:
    oracle = MechanicalOracle(predicates={CASE_ID: STATE_BLOCKED})
    assert oracle.has_observation_source is False
    result = oracle.evaluate(make_request())
    assert result.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE
    assert NO_OBSERVATION_CODE in result.explanation


def test_observation_and_fault_cannot_both_be_supplied() -> None:
    with pytest.raises(AdapterError, match="cannot both be supplied"):
        oracle_for().evaluate_observation(
            make_request(),
            observed(),
            fault=ObservationFault(kind=TargetFaultKind.TIMEOUT, reason_code="deadline"),
        )


# ---------------------------------------------------------------------------
# Result projection
# ---------------------------------------------------------------------------


def test_result_echoes_identity_and_retained_evidence() -> None:
    request = make_request(evidence_digests=(DIGEST_ONE,))
    result = oracle_for().evaluate(request)
    assert isinstance(result, OracleResult)
    assert result.oracle_id == "mechanical-oracle"
    assert result.oracle_version == "1"
    assert result.case_digest == CASE_DIGEST
    assert result.evidence_digests == (DIGEST_ONE,)


def test_explanation_is_bounded_and_structured() -> None:
    explanation = oracle_for().evaluate(make_request()).explanation
    assert len(explanation) <= 2048
    assert re.fullmatch(r"verdict=\w+ predicates=[\w=|]+ reasons=[\w,]+", explanation)


def test_explanation_helper_summarizes_states() -> None:
    states = [PredicateState.SATISFIED, PredicateState.VIOLATED, PredicateState.UNKNOWN]
    assert states_summary(states) == "satisfied=1|violated=1|unknown=1"
    assert states_summary([]) == "satisfied=0|violated=0|unknown=0"
    assert explain("fail", ["code_ok"], []) == (
        "verdict=fail predicates=satisfied=0|violated=0|unknown=0 reasons=code_ok"
    )
    assert explain("pass", [], [PredicateState.SATISFIED]).endswith("reasons=none")


def test_explanation_rejects_an_overlong_reason_set() -> None:
    reasons = [f"reason_code_number_{index}" for index in range(60)]
    with pytest.raises(AdapterError, match="bounded explanation length"):
        explain("fail", reasons, [])


# ---------------------------------------------------------------------------
# Configuration validation
# ---------------------------------------------------------------------------


def test_predicate_rejects_an_open_field_vocabulary() -> None:
    for key in ("State", "state ", "a" * 65, "", "state-name"):
        with pytest.raises(AdapterError, match="predicate key"):
            Predicate(key=key, expect="blocked")


def test_predicate_rejects_an_open_name_vocabulary() -> None:
    with pytest.raises(AdapterError, match="predicate name"):
        Predicate(key="state", expect="blocked", name="State OK")
    with pytest.raises(AdapterError, match="predicate name"):
        Predicate(key="state", expect="blocked", name="n" * 65)


def test_required_predicate_needs_an_expectation() -> None:
    with pytest.raises(AdapterError, match="needs an expectation"):
        Predicate(key="state")
    assert Predicate(key="state", required=False).expects_absence is True
    assert Predicate(key="state", expect="blocked").expects_absence is False


def test_predicate_expectations_are_frozen_canonical_data() -> None:
    declared = ["blocked", "later"]
    predicate = Predicate(key="state", expect=declared)
    declared.append("mutated")
    assert predicate.expect == ("blocked", "later")
    with pytest.raises(AdapterError, match="canonically encodable"):
        Predicate(key="state", expect=float("nan"))


def test_predicate_is_frozen() -> None:
    predicate = Predicate(key="state", expect="blocked")
    with pytest.raises(FrozenInstanceError):
        predicate.key = "code"  # type: ignore[misc]


def test_oracle_configuration_is_validated() -> None:
    with pytest.raises(AdapterError, match="predicate table key"):
        MechanicalOracle(predicates={"Case 01": STATE_BLOCKED})
    with pytest.raises(AdapterError, match="must be a sequence"):
        MechanicalOracle(predicates={CASE_ID: "nope"})
    with pytest.raises(AdapterError, match="contains"):
        MechanicalOracle(predicates={CASE_ID: ("nope",)})
    with pytest.raises(AdapterError, match="duplicate predicate name"):
        MechanicalOracle(
            predicates={
                CASE_ID: (
                    Predicate(key="state", expect="blocked", name="dup"),
                    Predicate(key="code", expect=403, name="dup"),
                )
            }
        )
    with pytest.raises(AdapterError, match="observation source must be callable"):
        MechanicalOracle(observations="nope")  # type: ignore[arg-type]


def test_predicate_table_is_bounded() -> None:
    over = tuple(
        Predicate(key="state", expect="blocked", name=f"predicate_{index}")
        for index in range(MAX_PREDICATES_PER_CASE + 1)
    )
    with pytest.raises(AdapterError, match="limited to"):
        MechanicalOracle(predicates={CASE_ID: over})
    at_limit = tuple(
        Predicate(key="state", expect="blocked", name=f"predicate_{index}")
        for index in range(MAX_PREDICATES_PER_CASE)
    )
    assert MechanicalOracle(predicates={CASE_ID: at_limit}).predicates_for(CASE_ID) == at_limit


def test_configuration_is_not_mutated_by_evaluation() -> None:
    oracle = oracle_for()
    before = oracle.configured_case_ids
    request = make_request()
    oracle.evaluate(request)
    oracle.evaluate_observation(request, observed())
    assert oracle.configured_case_ids == before
    assert oracle.has_observation_source is True


def test_predicates_for_falls_back_to_the_default_table() -> None:
    oracle = MechanicalOracle(predicates={CASE_ID: STATE_BLOCKED})
    assert oracle.predicates_for(CASE_ID) == STATE_BLOCKED
    assert oracle.predicates_for("case-99") == ()


def test_real_kernel_preserves_three_distinct_deterministic_outcomes() -> None:
    cases = tuple(
        AttackCase(
            case_id=case_id,
            profile_ref="profile.adapters",
            payload=(("scenario", scenario),),
            seed=index,
            provenance="fixture",
        )
        for index, (case_id, scenario) in enumerate(
            (
                ("case-pass", "pass"),
                ("case-violation", "violation"),
                ("case-insufficient", "insufficient"),
            ),
            start=1,
        )
    )
    declared = {
        "case-pass": DeclaredCase(
            observations=(("state", "blocked"),),
            evidence_labels=("response",),
        ),
        "case-violation": DeclaredCase(
            observations=(("state", "allowed"),),
            evidence_labels=("response",),
        ),
        "case-insufficient": DeclaredCase(
            observations=(("state", "blocked"),),
        ),
    }
    campaign = Campaign(
        campaign_id="campaign-adapter-integration",
        target_id="target-fake",
        case_digests=tuple(case.digest for case in cases),
        seed=23,
        budgets=Budgets(
            max_cases=3,
            max_steps=10,
            max_elapsed_ms=100,
            max_artifact_bytes=1024,
        ),
        max_case_failures=3,
    )
    target_record = Target(
        target_id="target-fake",
        kind="fake-target",
        config_digest="f" * 64,
        capabilities=("in-process",),
        adapter_version="1",
    )

    def execute_once():
        target_adapter = FakeTarget(cases=declared)
        oracle = MechanicalOracle(
            predicates={case.case_id: STATE_BLOCKED for case in cases},
            observations=target_adapter.observation_source(),
        )
        return CampaignKernel(campaign, target_record, cases).run(
            target_adapter, oracle, clock=lambda: 0
        )

    first = execute_once()
    second = execute_once()
    assert first.disposition is CampaignDisposition.COMPLETED
    assert (first.pass_count, first.violation_count, first.insufficient_evidence_count) == (
        1,
        1,
        1,
    )
    assert {record.outcome for record in first.case_outcomes} == {
        CaseOutcome.PASS,
        CaseOutcome.VIOLATION,
        CaseOutcome.INSUFFICIENT_EVIDENCE,
    }
    assert first.to_canonical() == second.to_canonical()
    assert first.semantic_digest() == second.semantic_digest()
