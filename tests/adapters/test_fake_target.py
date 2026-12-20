"""Fake target adapter: determinism, content-bound evidence, bounded data, injected inputs."""

from __future__ import annotations

import dataclasses
import hashlib
from typing import Any

import pytest

from adversarial_testing.adapters import (
    DEFAULT_ARTIFACT_BYTES,
    DEFAULT_STEPS,
    MAX_ARTIFACT_PATHS,
    MAX_DECLARED_ARTIFACT_PATHS,
    MAX_OBSERVATION_FIELDS,
    MAX_OBSERVATION_VALUE_CHARS,
    AdapterError,
    CaseFault,
    CaseRequest,
    DeclaredCase,
    EvidenceBinding,
    FakeTarget,
    MalformedReportError,
    Observation,
    ObservationFault,
    ObservationOutcome,
    ObservationStatus,
    TargetFaultKind,
    TargetOutcomeAdapter,
    TargetReport,
    UnavailableReason,
    sha256_content_identity,
)
from adversarial_testing.campaign import canonical_bytes, canonical_digest

CASE_ID = "case-01"
CAMPAIGN_ID = "campaign-01"
CASE_DIGEST = "a" * 64
NAMESPACE = "target-fake"


def make_request(
    *,
    case_id: str = CASE_ID,
    case_digest: str = CASE_DIGEST,
    namespace: str = NAMESPACE,
    seed: int = 7,
) -> CaseRequest:
    return CaseRequest(
        campaign_id=CAMPAIGN_ID,
        case_digest=case_digest,
        case_id=case_id,
        ordinal=0,
        seed=seed,
        payload={"steps_estimate": 4},
        namespace=namespace,
    )


def declared(**overrides: Any) -> DeclaredCase:
    base: dict[str, Any] = {
        "observations": (("state", "blocked"), ("code", 403)),
        "evidence_labels": ("response",),
        "steps": 3,
        "artifact_bytes": 128,
    }
    base.update(overrides)
    return DeclaredCase(**base)


def target(*, cases: dict[str, DeclaredCase] | None = None, **capabilities: Any) -> FakeTarget:
    return FakeTarget(
        cases={CASE_ID: declared()} if cases is None else cases, **capabilities
    )


def target_for(**overrides: Any) -> FakeTarget:
    """A target whose single declared case is built from ``declared(**overrides)``."""
    return FakeTarget(cases={CASE_ID: declared(**overrides)})


# ---------------------------------------------------------------------------
# Protocol conformance
# ---------------------------------------------------------------------------


def test_fake_target_satisfies_both_target_protocols() -> None:
    adapter = target()
    assert isinstance(adapter, TargetOutcomeAdapter)
    assert adapter.adapter_id == "fake-target"
    assert adapter.adapter_version == "1"


def test_observe_case_never_raises_for_a_declared_fault() -> None:
    adapter = target_for(fault=CaseFault(kind=TargetFaultKind.TIMEOUT, reason_code="deadline"))
    outcome = adapter.observe_case(make_request())
    assert isinstance(outcome, ObservationOutcome)
    assert outcome.status is ObservationStatus.FAILED


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------


def test_repeated_executions_return_identical_reports() -> None:
    adapter = target()
    request = make_request()
    first = adapter.execute_case(request)
    second = adapter.execute_case(request)
    assert first == second
    assert first.evidence_digests == second.evidence_digests
    assert first.artifact_paths == second.artifact_paths


def test_repeated_observations_are_identical_and_independent() -> None:
    adapter = target()
    request = make_request()
    first = adapter.observe_case(request)
    second = adapter.observe_case(request)
    assert first == second
    assert first.to_canonical() == second.to_canonical()
    assert first.observation is not None
    assert second.observation is not None
    assert first.observation is not second.observation
    assert first.observation.retained_evidence_digests == (
        second.observation.retained_evidence_digests
    )


def test_two_instances_with_equal_declarations_agree() -> None:
    request = make_request()
    left = target().execute_case(request)
    right = target().execute_case(request)
    assert left == right


def test_digests_are_stable_across_equal_declarations_in_any_order() -> None:
    request = make_request()
    one = FakeTarget(
        cases={
            CASE_ID: declared(observations=(("state", "blocked"), ("code", 403))),
            "case-02": DeclaredCase(observations=(("state", "allowed"),)),
        }
    ).execute_case(request)
    other = FakeTarget(
        cases={
            "case-02": DeclaredCase(observations=(("state", "allowed"),)),
            CASE_ID: declared(observations=(("code", 403), ("state", "blocked"))),
        }
    ).execute_case(request)
    assert one.evidence_digests == other.evidence_digests


def test_equal_observations_keep_one_digest_across_repeated_construction() -> None:
    request = make_request()
    digests = {target().execute_case(request).evidence_digests for _ in range(5)}
    assert len(digests) == 1


def test_pure_observation_capability_records_no_execution() -> None:
    adapter = target()
    request = make_request()
    adapter.observe_case(request)
    adapter.observe_case(request)
    assert adapter.execution_count(CASE_ID) == 0
    adapter.execute_case(request)
    assert adapter.execution_count(CASE_ID) == 1


# ---------------------------------------------------------------------------
# Evidence identity is bound to the observed content and its label
# ---------------------------------------------------------------------------


def test_generated_digest_is_a_content_digest_shape() -> None:
    digests = target().execute_case(make_request()).evidence_digests
    assert len(digests) == 1
    assert len(digests[0]) == 64
    assert all(char in "0123456789abcdef" for char in digests[0])


def test_changed_observed_content_changes_the_digest() -> None:
    request = make_request()
    blocked = target().execute_case(request).evidence_digests
    allowed = target_for(observations=(("state", "allowed"), ("code", 403))).execute_case(
        request
    ).evidence_digests
    assert blocked != allowed


def test_changed_nested_observed_content_changes_the_digest() -> None:
    request = make_request()
    shallow = target_for(observations=(("state", "blocked"), ("detail", {"attempt": 1})))
    deeper = target_for(observations=(("state", "blocked"), ("detail", {"attempt": 2})))
    assert shallow.execute_case(request).evidence_digests != deeper.execute_case(
        request
    ).evidence_digests


def test_changed_evidence_label_changes_the_digest() -> None:
    request = make_request()
    response = target_for(evidence_labels=("response",)).execute_case(request).evidence_digests
    trace = target_for(evidence_labels=("trace",)).execute_case(request).evidence_digests
    assert response != trace


def test_each_label_of_one_observation_gets_its_own_digest() -> None:
    report = target_for(evidence_labels=("response", "trace")).execute_case(make_request())
    assert len(report.evidence_digests) == 2
    assert len(set(report.evidence_digests)) == 2


def test_digest_is_not_recomputable_from_case_identity_alone() -> None:
    request = make_request()
    empty = FakeTarget(cases={CASE_ID: DeclaredCase(evidence_labels=("response",))})
    populated = target()
    assert empty.execute_case(request).evidence_digests != populated.execute_case(
        request
    ).evidence_digests


def test_digest_binds_case_identity_so_cases_never_share_evidence() -> None:
    left = make_request(case_id="case-01", case_digest="b" * 64)
    right = make_request(case_id="case-02", case_digest="c" * 64)
    adapter = FakeTarget(
        cases={
            "case-01": declared(),
            "case-02": declared(),
        }
    )
    assert adapter.execute_case(left).evidence_digests != adapter.execute_case(right).evidence_digests


def test_label_order_is_preserved() -> None:
    request = make_request()
    adapter = target_for(evidence_labels=("response", "trace"))
    outcome = adapter.observe_case(request)
    assert outcome.observation is not None
    assert [binding.label for binding in outcome.observation.evidence] == [
        "response",
        "trace",
    ]
    assert adapter.execute_case(request).evidence_digests == (
        outcome.observation.retained_evidence_digests
    )


def test_the_declared_label_sequence_is_part_of_the_bound_content() -> None:
    request = make_request()
    forward = target_for(evidence_labels=("response", "trace")).execute_case(request)
    reverse = target_for(evidence_labels=("trace", "response")).execute_case(request)
    assert set(forward.evidence_digests).isdisjoint(reverse.evidence_digests)


def test_content_identity_capability_is_injected_and_used() -> None:
    request = make_request()
    calls: list[Any] = []

    def identity(value: object) -> str:
        calls.append(value)
        return hashlib.sha512(canonical_bytes(value)).hexdigest()[:64]

    adapter = FakeTarget(cases={CASE_ID: declared()}, content_identity=identity)
    report = adapter.execute_case(request)
    assert calls
    assert report.evidence_digests[0] != target().execute_case(request).evidence_digests[0]


def test_default_identity_matches_the_injected_sha256_capability() -> None:
    request = make_request()
    explicit = FakeTarget(
        cases={CASE_ID: declared()}, content_identity=sha256_content_identity()
    )
    assert explicit.execute_case(request) == target().execute_case(request)


def test_generated_digest_matches_the_canonical_digest_of_its_bound_content() -> None:
    request = make_request()
    adapter = target()
    observation = adapter.declared_observation(CASE_ID)
    assert observation is not None
    content = observation.to_canonical()
    content.pop("evidence", None)
    expected = canonical_digest(
        {
            "case_digest": CASE_DIGEST,
            "case_id": CASE_ID,
            "content": content,
            "label": "response",
        }
    )
    assert adapter.execute_case(request).evidence_digests == (expected,)


def test_declared_digests_are_used_verbatim_in_label_order() -> None:
    first, second = "1" * 64, "2" * 64
    adapter = FakeTarget(
        cases={
            CASE_ID: declared(
                evidence_labels=("response", "trace"), evidence_digests=(first, second)
            )
        }
    )
    report = adapter.execute_case(make_request())
    assert report.evidence_digests == (first, second)


def test_declared_digest_count_must_match_the_labels() -> None:
    with pytest.raises(AdapterError, match="evidence digests"):
        FakeTarget(
            cases={
                CASE_ID: declared(
                    evidence_labels=("response", "trace"), evidence_digests=("1" * 64,)
                )
            }
        )


def test_declared_digests_must_be_unique() -> None:
    with pytest.raises(AdapterError, match="duplicate"):
        FakeTarget(
            cases={
                CASE_ID: declared(
                    evidence_labels=("response", "trace"),
                    evidence_digests=("1" * 64, "1" * 64),
                )
            }
        )


def test_declared_digests_must_be_digests() -> None:
    with pytest.raises(AdapterError, match="digest"):
        DeclaredCase(evidence_labels=("response",), evidence_digests=("not-a-digest",))
    with pytest.raises(AdapterError, match="digest"):
        DeclaredCase(evidence_labels=("response",), evidence_digests=("A" * 64,))


# ---------------------------------------------------------------------------
# Bounded, immutable observation data
# ---------------------------------------------------------------------------


def test_observation_freezes_and_copies_caller_data() -> None:
    fields: dict[str, Any] = {"state": "blocked", "detail": {"attempt": 1}}
    observation = Observation(fields=fields, evidence_labels=("response",))
    fields["state"] = "allowed"
    fields["detail"]["attempt"] = 9
    fields["injected"] = "late"
    assert observation.fields is not None
    assert observation.fields["state"] == "blocked"
    assert observation.fields["detail"] == {"attempt": 1}
    assert "injected" not in observation.fields


def test_observation_fields_are_immutable() -> None:
    observation = Observation(fields={"state": "blocked"})
    assert observation.fields is not None
    with pytest.raises(TypeError):
        observation.fields["state"] = "allowed"  # type: ignore[index]


def test_to_canonical_returns_fresh_containers() -> None:
    observation = Observation(fields={"state": "blocked"}, steps=2, artifact_bytes=8)
    first = observation.to_canonical()
    first["fields"]["state"] = "allowed"
    first["steps"] = 99
    assert observation.to_canonical()["fields"]["state"] == "blocked"
    assert observation.to_canonical()["steps"] == 2


def test_observation_rejects_unbounded_and_noncanonical_values() -> None:
    with pytest.raises(AdapterError, match="256 characters"):
        Observation(fields={"state": "x" * (MAX_OBSERVATION_VALUE_CHARS + 1)})
    with pytest.raises(AdapterError, match="256 characters"):
        Observation(fields={"nested": {"deep": {"deeper": "x" * 300}}})
    with pytest.raises(AdapterError, match="canonically encodable"):
        Observation(fields={"state": {1, 2}})
    with pytest.raises(AdapterError, match="canonically encodable"):
        Observation(fields={"state": float("nan")})


def test_observation_rejects_unbounded_field_names_and_counts() -> None:
    with pytest.raises(AdapterError, match="field key"):
        Observation(fields={"State": "blocked"})
    with pytest.raises(AdapterError, match="field key"):
        Observation(fields={"a" * 65: "blocked"})
    with pytest.raises(AdapterError, match="observation fields are limited"):
        Observation(fields={f"field_{index}": index for index in range(MAX_OBSERVATION_FIELDS + 1)})


def test_observation_rejects_unbounded_usage_and_labels() -> None:
    with pytest.raises(ValueError, match="steps"):
        Observation(steps=-1)
    with pytest.raises(ValueError, match="artifact_bytes"):
        Observation(artifact_bytes=-1)
    with pytest.raises(AdapterError, match="evidence_labels"):
        Observation(evidence_labels=("Response",))
    with pytest.raises(AdapterError, match="evidence_labels"):
        Observation(evidence_labels=("x" * 129,))
    with pytest.raises(AdapterError, match="evidence_labels"):
        Observation(evidence_labels=("ok", ""))


def test_observation_rejects_non_binding_evidence() -> None:
    with pytest.raises(AdapterError, match="EvidenceBinding"):
        Observation(evidence=("not-a-binding",))  # type: ignore[arg-type]
    with pytest.raises(AdapterError, match="EvidenceBinding"):
        Observation(fields={"a": 1}, evidence=(("response", "x" * 64),))  # type: ignore[arg-type]


def test_observation_exposes_its_bindings_in_declared_order() -> None:
    observation = Observation(
        fields={"state": "blocked"},
        evidence=(
            EvidenceBinding("trace", "2" * 64),
            EvidenceBinding("response", "1" * 64),
        ),
        evidence_labels=("trace", "response"),
    )
    assert observation.retained_evidence_digests == ("2" * 64, "1" * 64)
    binding = observation.binding_for("response")
    assert binding is not None
    assert binding.digest == "1" * 64
    assert observation.binding_for("missing") is None


def test_declared_case_rejects_bad_identifiers_and_types() -> None:
    with pytest.raises(AdapterError, match="declared case id"):
        FakeTarget(cases={"case 01": declared()})
    with pytest.raises(AdapterError, match="declared case id"):
        FakeTarget(cases={"-case": declared()})
    with pytest.raises(AdapterError, match="declared case id"):
        FakeTarget(cases={"": declared()})
    with pytest.raises(AdapterError, match="DeclaredCase"):
        FakeTarget(cases={CASE_ID: {"observations": ()}})  # type: ignore[dict-item]
    with pytest.raises(AdapterError, match="unusable"):
        FakeTarget(cases={CASE_ID: DeclaredCase(observations=(("Bad-Key", "x"),))})
    with pytest.raises(AdapterError, match="CaseFault"):
        DeclaredCase(fault="timeout")  # type: ignore[arg-type]


def test_declared_case_rejects_negative_usage() -> None:
    with pytest.raises(ValueError, match="steps"):
        DeclaredCase(steps=-1)
    with pytest.raises(ValueError, match="artifact_bytes"):
        DeclaredCase(artifact_bytes=-1)


def test_declared_case_defaults_are_bounded() -> None:
    declared_case = DeclaredCase()
    assert declared_case.steps == DEFAULT_STEPS
    assert declared_case.artifact_bytes == DEFAULT_ARTIFACT_BYTES
    assert declared_case.artifact_count == 0
    assert declared_case.fault is None


def test_declared_case_is_frozen() -> None:
    declared_case = DeclaredCase()
    with pytest.raises(dataclasses.FrozenInstanceError):
        declared_case.steps = 9  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Faults are values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", list(TargetFaultKind))
def test_every_fault_kind_is_a_bounded_value(kind: TargetFaultKind) -> None:
    adapter = target_for(
        fault=CaseFault(kind=kind, reason_code="injected", detail="because", elapsed_ms=12)
    )
    outcome = adapter.observe_case(make_request())
    assert outcome.is_observed is False
    assert outcome.observation is None
    assert outcome.fault is not None
    assert outcome.fault.kind is kind
    assert outcome.fault.reason_code == "injected"
    assert outcome.fault.detail == "because"
    assert outcome.fault.elapsed_ms == 12
    assert outcome.to_canonical()["fault"]["kind"] == kind.value


def test_repeated_faults_are_identical_values() -> None:
    adapter = target_for(fault=CaseFault(kind=TargetFaultKind.UNAVAILABLE, reason_code="held"))
    assert adapter.observe_case(make_request()) == adapter.observe_case(make_request())


def test_faults_never_become_reports() -> None:
    adapter = target_for(fault=CaseFault(kind=TargetFaultKind.MALFORMED, reason_code="bad_shape"))
    with pytest.raises(MalformedReportError, match="malformed:bad_shape"):
        adapter.execute_case(make_request())
    assert adapter.execution_count(CASE_ID) == 1


def test_undeclared_case_is_an_unavailable_value() -> None:
    adapter = target()
    outcome = adapter.observe_case(make_request(case_id="case-99", case_digest="f" * 64))
    assert outcome.fault is not None
    assert outcome.fault.kind is TargetFaultKind.UNAVAILABLE
    assert outcome.fault.reason_code == UnavailableReason.NOT_PROVISIONED.value
    with pytest.raises(MalformedReportError, match="not_provisioned"):
        adapter.execute_case(make_request(case_id="case-99", case_digest="f" * 64))


def test_unavailable_reason_is_configurable() -> None:
    adapter = FakeTarget(unavailable_reason=UnavailableReason.OPERATOR_HOLD)
    assert adapter.unavailable_reason is UnavailableReason.OPERATOR_HOLD
    outcome = adapter.observe_case(make_request())
    assert outcome.fault is not None
    assert outcome.fault.reason_code == "operator_hold"


def test_elapsed_milliseconds_come_from_the_injected_clock() -> None:
    readings = iter([11, 22, 33])
    adapter = FakeTarget(
        cases={
            CASE_ID: declared(),
            "case-02": DeclaredCase(fault=CaseFault(TargetFaultKind.TIMEOUT, "deadline")),
        },
        elapsed=lambda: next(readings),
    )
    unprovisioned = adapter.observe_case(make_request(case_id="case-99", case_digest="f" * 64))
    timed_out = adapter.observe_case(make_request(case_id="case-02", case_digest="b" * 64))
    assert unprovisioned.fault is not None
    assert unprovisioned.fault.elapsed_ms == 11
    assert timed_out.fault is not None
    assert timed_out.fault.elapsed_ms == 22


def test_declared_fault_elapsed_overrides_the_injected_clock() -> None:
    adapter = FakeTarget(
        cases={CASE_ID: DeclaredCase(fault=CaseFault(TargetFaultKind.TIMEOUT, "deadline", elapsed_ms=7))},
        elapsed=lambda: 999,
    )
    outcome = adapter.observe_case(make_request())
    assert outcome.fault is not None
    assert outcome.fault.elapsed_ms == 7


def test_without_a_clock_elapsed_stays_unset() -> None:
    outcome = target().observe_case(make_request(case_id="case-99", case_digest="f" * 64))
    assert outcome.fault is not None
    assert outcome.fault.elapsed_ms is None


def test_fault_values_are_bounded() -> None:
    with pytest.raises(AdapterError, match="reason_code"):
        CaseFault(kind=TargetFaultKind.TIMEOUT, reason_code="Deadline Exceeded")
    with pytest.raises(AdapterError, match="reason_code"):
        CaseFault(kind=TargetFaultKind.TIMEOUT, reason_code="t" * 65)
    with pytest.raises(AdapterError, match="detail"):
        CaseFault(kind=TargetFaultKind.TIMEOUT, reason_code="deadline", detail="x" * 2049)
    with pytest.raises(AdapterError, match="elapsed_ms"):
        CaseFault(kind=TargetFaultKind.TIMEOUT, reason_code="deadline", elapsed_ms=-1)
    with pytest.raises(AdapterError, match="TargetFaultKind"):
        CaseFault(kind="nope", reason_code="deadline")  # type: ignore[arg-type]


def test_outcome_rejects_inconsistent_observation_and_fault() -> None:
    observation = Observation(fields={"state": "blocked"})
    fault = ObservationFault(kind=TargetFaultKind.TIMEOUT, reason_code="deadline")
    with pytest.raises(AdapterError, match="requires an Observation"):
        ObservationOutcome(ObservationStatus.OBSERVED)
    with pytest.raises(AdapterError, match="cannot carry a fault"):
        ObservationOutcome(ObservationStatus.OBSERVED, observation=observation, fault=fault)
    with pytest.raises(AdapterError, match="requires an ObservationFault"):
        ObservationOutcome(ObservationStatus.FAILED)
    with pytest.raises(AdapterError, match="cannot carry an observation"):
        ObservationOutcome(ObservationStatus.FAILED, observation=observation, fault=fault)
    assert ObservationOutcome.observed(observation).is_observed is True
    assert ObservationOutcome.failed(fault).is_observed is False
    assert ObservationOutcome.observed(observation).observation is observation
    assert ObservationOutcome.failed(fault).fault is fault


# ---------------------------------------------------------------------------
# Artifact paths and the integrated report bound
# ---------------------------------------------------------------------------


def test_artifact_paths_stay_inside_the_request_namespace() -> None:
    report = FakeTarget(cases={CASE_ID: declared(artifact_count=3)}).execute_case(make_request())
    assert len(report.artifact_paths) == 3
    assert all(path.startswith(f"{NAMESPACE}/{CASE_DIGEST}/") for path in report.artifact_paths)
    assert all(path.endswith(".json") for path in report.artifact_paths)


def test_artifact_paths_follow_the_request_namespace() -> None:
    report = FakeTarget(cases={CASE_ID: declared(artifact_count=1)}).execute_case(
        make_request(namespace="target-fake-2")
    )
    assert report.artifact_paths[0].startswith("target-fake-2/")


def test_artifact_count_bound_matches_the_integrated_report() -> None:
    assert MAX_DECLARED_ARTIFACT_PATHS == MAX_ARTIFACT_PATHS
    at_limit = FakeTarget(
        cases={CASE_ID: declared(artifact_count=MAX_DECLARED_ARTIFACT_PATHS)}
    ).execute_case(make_request())
    assert isinstance(at_limit, TargetReport)
    assert len(at_limit.artifact_paths) == MAX_DECLARED_ARTIFACT_PATHS


def test_artifact_count_above_the_report_bound_is_rejected_at_construction() -> None:
    with pytest.raises(AdapterError, match="artifact_count is limited"):
        DeclaredCase(artifact_count=MAX_DECLARED_ARTIFACT_PATHS + 1)
    with pytest.raises(AdapterError, match="artifact_count is limited"):
        DeclaredCase(artifact_count=10**9)
    with pytest.raises(AdapterError, match="artifact_count is limited"):
        declared(artifact_count=MAX_DECLARED_ARTIFACT_PATHS + 1)


class _IterationProbe:
    """A sequence that records whether anything ever iterated it."""

    def __init__(self) -> None:
        self.iterated = False

    def __iter__(self):
        self.iterated = True
        return iter(())


def test_oversized_artifact_count_is_rejected_before_any_allocation() -> None:
    """The bound is a scalar check, so no sequence is copied for an oversized count."""
    observations = _IterationProbe()
    labels = _IterationProbe()
    digests = _IterationProbe()
    with pytest.raises(AdapterError, match="artifact_count is limited"):
        DeclaredCase(
            observations=observations,  # type: ignore[arg-type]
            evidence_labels=labels,  # type: ignore[arg-type]
            evidence_digests=digests,  # type: ignore[arg-type]
            artifact_count=10**12,
        )
    assert observations.iterated is False
    assert labels.iterated is False
    assert digests.iterated is False


def test_a_valid_declaration_at_the_bound_allocates_exactly_its_paths() -> None:
    adapter = FakeTarget(
        cases={CASE_ID: DeclaredCase(observations=(("state", "blocked"),), artifact_count=2)}
    )
    assert len(adapter.artifact_paths(make_request())) == 2
    assert FakeTarget(cases={CASE_ID: declared()}).artifact_paths(make_request()) == ()


def test_artifact_count_must_be_a_bounded_uint() -> None:
    with pytest.raises(ValueError, match="artifact_count"):
        DeclaredCase(artifact_count=-1)


def test_report_usage_comes_from_the_declaration() -> None:
    report = FakeTarget(cases={CASE_ID: declared(steps=9, artifact_bytes=4096)}).execute_case(
        make_request()
    )
    assert report.steps == 9
    assert report.artifact_bytes == 4096


def test_configuration_is_not_mutated_by_execution() -> None:
    adapter = target()
    before = adapter.declared_observation(CASE_ID)
    request = make_request()
    adapter.execute_case(request)
    adapter.observe_case(request)
    assert adapter.declared_observation(CASE_ID) == before
    assert adapter.declared_case_ids == (CASE_ID,)


def test_declared_observation_is_available_before_execution() -> None:
    observation = target().declared_observation(CASE_ID)
    assert observation is not None
    assert observation.fields is not None
    assert dict(observation.fields) == {"code": 403, "state": "blocked"}
    assert target().declared_observation("case-99") is None
