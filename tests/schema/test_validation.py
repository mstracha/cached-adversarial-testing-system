"""Schema selection, closed boundaries, bounds, and deterministic diagnostics.

Each test names the revision-1 defect it regresses: fixture/schema vocabulary disagreement,
missing oracle evidence accepted as a pass, unstructured or unsorted diagnostics, and
path-derived schema lookup.
"""

from __future__ import annotations

import copy
import json
import math
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from adversarial_testing.campaign import (
    AttackCase,
    Budgets,
    Campaign,
    CampaignDisposition,
    CampaignResult,
    CaseDisposition,
    CaseOutcome,
    CaseOutcomeRecord,
    CaseUsage,
    Event,
    EventKind,
    OracleOutcome,
    OracleResult,
    StopReason,
    Target,
    canonical_digest,
)
from adversarial_testing.schema import (
    CORE_SCHEMA_NAMES,
    MAX_DIAGNOSTICS,
    MAX_RECORDS,
    SchemaLoadError,
    SchemaSelectionError,
    core_schema_names,
    core_validator,
    load_core_schema,
    validate_record,
    validate_records,
)
from adversarial_testing.schema.validation import (
    MAX_CANONICAL_BYTES,
    MAX_MEMBERS,
    MAX_MESSAGE_CHARS,
    MAX_NODES,
    MAX_PATH_SEGMENTS,
    MAX_VALIDATOR_ERRORS,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "core"

CAMPAIGN_DIGEST = "ae95c44ee01c748a70fa20136ba0e6d4afda449c4ffec94bb7a551d5e78e259e"
D1 = "1" * 64
D2 = "2" * 64
D3 = "3" * 64
E1 = "e" * 64

ORACLE_OUTCOMES = (
    "pass",
    "violation",
    "not_applicable",
    "insufficient_evidence",
    "oracle_error",
)
TERMINAL_DISPOSITIONS = (
    "completed",
    "rejected",
    "cancelled",
    "budget_exhausted",
    "infrastructure_failed",
)
TERMINAL_STOP_REASONS = (
    "validation_failure",
    "target_failure",
    "oracle_failure",
    "evidence_unreliable",
    "digest_conflict",
    "unsafe_artifact_path",
    "cancellation",
    "operator_request",
    "case_budget",
    "step_budget",
    "elapsed_budget",
    "artifact_byte_budget",
    "failure_budget",
    "work_complete",
)
EVENT_KINDS = (
    "campaign_created",
    "campaign_validated",
    "campaign_rejected",
    "campaign_started",
    "case_scheduled",
    "case_skipped",
    "case_started",
    "case_finished",
    "campaign_stopping",
    "campaign_cancelled",
    "campaign_completed",
    "campaign_budget_exhausted",
    "campaign_infrastructure_failed",
)


def make_campaign() -> Campaign:
    return Campaign(
        campaign_id="camp-001",
        target_id="tci-fake-target",
        case_digests=(D1, D2, D3),
        seed=20261129,
        budgets=Budgets(
            max_cases=8, max_steps=64, max_elapsed_ms=60000, max_artifact_bytes=524288
        ),
        max_case_failures=1,
    )


def make_case() -> AttackCase:
    return AttackCase(
        case_id="case-alpha",
        profile_ref="tci.scenario.v1",
        payload={
            "steps_estimate": 2,
            "artifact_bytes_estimate": 1024,
            "note": "café-日本",
            "matrix": [[1, 2], [3, 4]],
            "threshold": 0.5,
            "enabled": True,
            "sentinel": None,
        },
        seed=7,
        provenance="fixture",
    )


def make_target() -> Target:
    return Target(
        target_id="tci-fake-target",
        kind="fake",
        config_digest="a" * 64,
        capabilities=("fixture",),
        adapter_version="1",
    )


def make_oracle_result(case_digest: str = D1) -> OracleResult:
    return OracleResult(
        oracle_id="fixture-oracle",
        oracle_version="1",
        case_digest=case_digest,
        outcome=OracleOutcome.PASS,
        evidence_digests=(E1,),
        explanation="fixture evidence retained",
    )


def make_result() -> CampaignResult:
    campaign = make_campaign()
    records = (
        CaseOutcomeRecord(
            case_digest=D1,
            disposition=CaseDisposition.EXECUTED,
            outcome=CaseOutcome.PASS,
            oracle_result=make_oracle_result(D1),
            usage=CaseUsage(steps=2, artifact_bytes=1024),
        ),
        CaseOutcomeRecord(
            case_digest=D2,
            disposition=CaseDisposition.EXECUTED,
            outcome=CaseOutcome.INSUFFICIENT_EVIDENCE,
            oracle_result=OracleResult(
                oracle_id="fixture-oracle",
                oracle_version="1",
                case_digest=D2,
                outcome=OracleOutcome.INSUFFICIENT_EVIDENCE,
                evidence_digests=(),
                explanation="no evidence retained",
            ),
            usage=CaseUsage(steps=1, artifact_bytes=0),
            reason=StopReason.NONE,
        ),
        CaseOutcomeRecord(
            case_digest=D3,
            disposition=CaseDisposition.SKIPPED,
            outcome=CaseOutcome.NOT_EVALUATED,
            oracle_result=None,
            usage=CaseUsage(),
            reason=StopReason.CASE_BUDGET,
        ),
    )
    return CampaignResult(
        campaign_id="camp-001",
        disposition=CampaignDisposition.COMPLETED,
        stop_reason=StopReason.WORK_COMPLETE,
        campaign_digest=campaign.digest(),
        selection_digest=campaign.selection_digest(),
        adapter_digest=canonical_digest({"adapter_id": "fake-target", "adapter_version": "1"}),
        events_digest=canonical_digest(
            [canonical_digest({"sequence": 1, "event_kind": "campaign_created"})]
        ),
        cases_selected=3,
        cases_executed=2,
        cases_skipped=1,
        pass_count=1,
        violation_count=0,
        not_applicable_count=0,
        insufficient_evidence_count=1,
        oracle_error_count=0,
        target_error_count=0,
        failure_count=1,
        steps_used=3,
        elapsed_ms_used=1500,
        artifact_bytes_used=1024,
        evidence_root_digest=canonical_digest(sorted({E1})),
        case_outcomes=records,
    )


def make_event() -> Event:
    return Event(
        sequence=1,
        campaign_id="camp-001",
        event_kind=EventKind.CAMPAIGN_CREATED,
        payload={"campaign_digest": CAMPAIGN_DIGEST, "cases_selected": 3},
    )


def mutated(record: dict[str, Any], **changes: Any) -> dict[str, Any]:
    clone = copy.deepcopy(record)
    clone.update(changes)
    return clone


def kinds(result: dict[str, Any]) -> set[str]:
    return {diagnostic["kind"] for diagnostic in result["diagnostics"]}


def pointers(result: dict[str, Any]) -> list[str]:
    return [diagnostic["pointer"] for diagnostic in result["diagnostics"]]


VALID_RECORDS: dict[str, dict[str, Any]] = {
    "campaign.schema.json": make_campaign().to_canonical(),
    "target.schema.json": make_target().to_canonical(),
    "attack-case.schema.json": make_case().to_canonical(),
    "oracle-result.schema.json": make_oracle_result().to_canonical(),
    "event.schema.json": make_event().to_canonical(),
    "campaign-result.schema.json": make_result().to_canonical(),
}


def test_allowlist_is_the_six_core_record_schemas() -> None:
    assert core_schema_names() == (
        "attack-case.schema.json",
        "campaign-result.schema.json",
        "campaign.schema.json",
        "event.schema.json",
        "oracle-result.schema.json",
        "target.schema.json",
    )
    assert CORE_SCHEMA_NAMES == frozenset(core_schema_names())


@pytest.mark.parametrize("schema_name", sorted(VALID_RECORDS))
def test_integrated_canonical_records_validate(schema_name: str) -> None:
    record = VALID_RECORDS[schema_name]
    result = validate_record(record, schema_name)
    assert result["valid"] is True, result["diagnostics"]
    assert result["status"] == "valid"
    assert result["diagnostics"] == []
    assert result["diagnostic_count"] == 0
    assert result["diagnostics_truncated"] is False
    assert result["schema_name"] == schema_name
    assert result["record_digest"] == canonical_digest(record)
    assert len(result["record_digest"]) == 64


def test_valid_campaign_fixture_agrees_with_the_integrated_model() -> None:
    fixture = json.loads((FIXTURES / "valid-campaign.json").read_text(encoding="utf-8"))
    model = make_campaign().to_canonical()
    assert fixture == model
    result = validate_record(fixture, "campaign.schema.json")
    assert result["valid"] is True
    assert result["record_digest"] == CAMPAIGN_DIGEST
    assert result["record_digest"] == make_campaign().digest()


def test_valid_result_fixture_agrees_with_the_integrated_model() -> None:
    fixture = json.loads((FIXTURES / "valid-result.json").read_text(encoding="utf-8"))
    model = make_result().to_canonical()
    assert fixture == model
    result = validate_record(fixture, "campaign-result.schema.json")
    assert result["valid"] is True
    assert result["record_digest"] == canonical_digest(model)


@pytest.mark.parametrize("schema_name", sorted(VALID_RECORDS))
def test_missing_required_field_is_invalid(schema_name: str) -> None:
    schema = load_core_schema(schema_name)
    for field in schema["required"]:
        record = copy.deepcopy(VALID_RECORDS[schema_name])
        del record[field]
        result = validate_record(record, schema_name)
        assert result["valid"] is False, f"{schema_name} accepted a missing {field!r}"
        assert "required" in kinds(result)
        assert f"/{field}" in pointers(result)


@pytest.mark.parametrize("schema_name", sorted(VALID_RECORDS))
def test_closed_boundaries_reject_unknown_fields(schema_name: str) -> None:
    record = copy.deepcopy(VALID_RECORDS[schema_name])
    record["revision_one_vocabulary"] = "closed"
    record["target_profile"] = "closed"
    record["__proto__"] = "closed"
    result = validate_record(record, schema_name)
    assert result["valid"] is False
    assert "additionalProperties" in kinds(result)
    assert all(
        diagnostic["field"].startswith("member-")
        for diagnostic in result["diagnostics"]
        if diagnostic["kind"] == "additionalProperties"
    )


@pytest.mark.parametrize("schema_name", sorted(VALID_RECORDS))
def test_schema_documents_are_closed_draft_2020_12_objects(schema_name: str) -> None:
    document = load_core_schema(schema_name)
    assert document["type"] == "object"
    assert document["additionalProperties"] is False
    assert document["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert document["$id"].startswith("https://musicshaper.dev/adversarial-testing/ats-core-v1/")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("campaign_id", ""),
        ("campaign_id", "x" * 129),
        ("campaign_id", "-leading-hyphen"),
        ("campaign_id", "café"),
        ("campaign_id", "path/traversal"),
        ("campaign_id", "trailing "),
        ("target_id", "spaces not allowed"),
        ("seed", -1),
        ("seed", 18446744073709551616),
        ("seed", 1.0),
        ("seed", "7"),
        ("seed", True),
        ("max_case_failures", -1),
        ("max_case_failures", True),
    ],
)
def test_campaign_identifier_and_uint64_bounds(field: str, value: Any) -> None:
    record = mutated(VALID_RECORDS["campaign.schema.json"], **{field: value})
    assert validate_record(record, "campaign.schema.json")["valid"] is False


def test_campaign_budget_bounds() -> None:
    base = VALID_RECORDS["campaign.schema.json"]
    for field in ("max_cases", "max_steps", "max_elapsed_ms", "max_artifact_bytes"):
        budgets = dict(base["budgets"])
        budgets[field] = 0
        result = validate_record(mutated(base, budgets=budgets), "campaign.schema.json")
        assert result["valid"] is False
        assert f"/budgets/{field}" in pointers(result)
        budgets[field] = 18446744073709551616
        assert validate_record(mutated(base, budgets=budgets), "campaign.schema.json")["valid"] is True
        budgets[field] = 1.0
        assert validate_record(mutated(base, budgets=budgets), "campaign.schema.json")["valid"] is False
        budgets[field] = True
        assert validate_record(mutated(base, budgets=budgets), "campaign.schema.json")["valid"] is False


def test_campaign_case_digest_bounds() -> None:
    base = VALID_RECORDS["campaign.schema.json"]
    result = validate_record(mutated(base, case_digests=[D1, D1]), "campaign.schema.json")
    assert result["valid"] is False
    assert "uniqueItems" in kinds(result)
    for bad in (["Z" * 64], ["1" * 63], ["A" * 64], [D1] * 4097, ["1" * 64 + "0"], [0], [None]):
        assert validate_record(mutated(base, case_digests=bad), "campaign.schema.json")["valid"] is False
    assert validate_record(mutated(base, case_digests=[]), "campaign.schema.json")["valid"] is True


def test_attack_case_payload_is_a_bounded_pair_array() -> None:
    base = VALID_RECORDS["attack-case.schema.json"]
    for bad in (
        {"steps_estimate": 2},
        [["steps_estimate"]],
        [["steps_estimate", 2], "extra"],
        [["steps_estimate", 2], ["steps_estimate", 3], ["steps_estimate", 4]],
        [2, 3],
        [["steps_estimate", 2, 3]],
    ):
        assert validate_record(mutated(base, payload=bad), "attack-case.schema.json")["valid"] is False
    good = [["steps_estimate", 2], ["steps_estimate2", 3]]
    assert validate_record(mutated(base, payload=good), "attack-case.schema.json")["valid"] is True


def nested(depth: int, leaf: Any = 1) -> Any:
    value = leaf
    for _ in range(depth):
        value = [value]
    return value


def test_attack_case_payload_depth_and_breadth_are_bounded() -> None:
    base = VALID_RECORDS["attack-case.schema.json"]
    assert validate_record(mutated(base, payload=[["deep", nested(15)]]), "attack-case.schema.json")["valid"] is True
    assert validate_record(mutated(base, payload=[["deep", nested(16)]]), "attack-case.schema.json")["valid"] is False
    assert validate_record(mutated(base, payload=[["deep", nested(17)]]), "attack-case.schema.json")["valid"] is False
    assert validate_record(mutated(base, payload=[["deep", nested(15, leaf=[])]], ), "attack-case.schema.json")["valid"] is True
    obj: Any = 1
    for _ in range(15):
        obj = {"a": obj}
    assert validate_record(mutated(base, payload=[["obj", obj]]), "attack-case.schema.json")["valid"] is True
    obj = {"a": obj}
    assert validate_record(mutated(base, payload=[["obj", obj]]), "attack-case.schema.json")["valid"] is False
    assert validate_record(mutated(base, payload=[[f"k{i}", i] for i in range(65)]), "attack-case.schema.json")["valid"] is False
    assert validate_record(mutated(base, payload=[["wide", [1] * 65]]), "attack-case.schema.json")["valid"] is False
    assert validate_record(mutated(base, payload=[["obj", {f"k{i}": i for i in range(65)}]]), "attack-case.schema.json")["valid"] is False
    assert validate_record(mutated(base, payload=[["note", "x" * 4097]]), "attack-case.schema.json")["valid"] is True
    assert validate_record(mutated(base, payload=[["k" * 513, 1]]), "attack-case.schema.json")["valid"] is True
    assert validate_record(mutated(base, payload=[["large", 2**80]]), "attack-case.schema.json")["valid"] is True


def test_attack_case_rejects_out_of_range_numbers_and_non_string_keys() -> None:
    base = VALID_RECORDS["attack-case.schema.json"]
    assert validate_record(mutated(base, payload=[["threshold", 1e400]]), "attack-case.schema.json")["valid"] is False
    for value in (18446744073709551616, -9223372036854775809):
        assert validate_record(mutated(base, payload=[["threshold", value]]), "attack-case.schema.json")["valid"] is True
    assert validate_record(mutated(base, payload=[["obj", {1: "not a string key"}]]), "attack-case.schema.json")["valid"] is False
    assert validate_record(mutated(base, payload=[["", 1]]), "attack-case.schema.json")["valid"] is False
    assert validate_record(mutated(base, payload=[["k" * 513, 1]]), "attack-case.schema.json")["valid"] is True


def test_oracle_result_outcome_enum_is_closed() -> None:
    base = VALID_RECORDS["oracle-result.schema.json"]
    for outcome in ORACLE_OUTCOMES:
        record = mutated(base, outcome=outcome, evidence_digests=[E1])
        assert validate_record(record, "oracle-result.schema.json")["valid"] is True
    for outcome in ("PASS", "unknown", "", "not_evaluated", "target_error", 1, None, True):
        record = mutated(base, outcome=outcome, evidence_digests=[E1])
        assert validate_record(record, "oracle-result.schema.json")["valid"] is False


def test_missing_evidence_can_never_validate_as_a_passing_oracle_result() -> None:
    base = VALID_RECORDS["oracle-result.schema.json"]
    result = validate_record(mutated(base, evidence_digests=[]), "oracle-result.schema.json")
    assert result["valid"] is False
    assert "/evidence_digests" in pointers(result)
    for outcome in ("violation", "not_applicable", "insufficient_evidence", "oracle_error"):
        record = mutated(base, outcome=outcome, evidence_digests=[])
        assert validate_record(record, "oracle-result.schema.json")["valid"] is True


def test_oracle_result_evidence_and_explanation_bounds() -> None:
    base = VALID_RECORDS["oracle-result.schema.json"]
    for bad in ([E1] * 65, ["not-a-digest"], ["A" * 64], [0], [None]):
        assert validate_record(mutated(base, evidence_digests=bad), "oracle-result.schema.json")["valid"] is False
    assert validate_record(mutated(base, explanation="x" * 513), "oracle-result.schema.json")["valid"] is False
    assert validate_record(mutated(base, case_digest="Z" * 64), "oracle-result.schema.json")["valid"] is False


def test_event_kind_enum_is_closed_and_sequence_is_bounded() -> None:
    base = VALID_RECORDS["event.schema.json"]
    for event_kind in EVENT_KINDS:
        assert validate_record(mutated(base, event_kind=event_kind), "event.schema.json")["valid"] is True
    for event_kind in ("CAMPAIGN_CREATED", "model_invocation", "tool_call", "", 1, None):
        assert validate_record(mutated(base, event_kind=event_kind), "event.schema.json")["valid"] is False
    for sequence in (-1, 18446744073709551616, 1.0, "1", True):
        assert validate_record(mutated(base, sequence=sequence), "event.schema.json")["valid"] is False


def test_event_carries_no_wall_clock_or_host_path_field() -> None:
    base = VALID_RECORDS["event.schema.json"]
    for field in ("timestamp", "created_at", "wall_clock", "path", "hostname", "pid"):
        result = validate_record(mutated(base, **{field: "2026-11-29T00:00:00Z"}), "event.schema.json")
        assert result["valid"] is False
        assert "additionalProperties" in kinds(result)
        assert field not in json.dumps(result, sort_keys=True)


def test_event_case_digest_is_null_or_lowercase_digest() -> None:
    base = VALID_RECORDS["event.schema.json"]
    assert validate_record(mutated(base, case_digest=D1), "event.schema.json")["valid"] is True
    for bad in ("A" * 64, 0, "", "1" * 63, True):
        assert validate_record(mutated(base, case_digest=bad), "event.schema.json")["valid"] is False


def test_event_payload_matches_the_unbounded_integrated_model() -> None:
    base = VALID_RECORDS["event.schema.json"]
    assert validate_record(mutated(base, payload={"deep": nested(15)}), "event.schema.json")["valid"] is True
    assert validate_record(mutated(base, payload={"deep": nested(16)}), "event.schema.json")["valid"] is True
    assert validate_record(mutated(base, payload={f"k{i}": i for i in range(65)}), "event.schema.json")["valid"] is True
    assert validate_record(mutated(base, payload={"a": [1] * 65}), "event.schema.json")["valid"] is True
    assert validate_record(mutated(base, payload={"a": "x" * 4097}), "event.schema.json")["valid"] is True


def test_campaign_result_vocabularies_are_closed() -> None:
    base = VALID_RECORDS["campaign-result.schema.json"]
    valid_pairs = {
        "completed": "work_complete",
        "rejected": "validation_failure",
        "cancelled": "cancellation",
        "budget_exhausted": "case_budget",
        "infrastructure_failed": "target_failure",
    }
    for disposition, stop_reason in valid_pairs.items():
        record = mutated(base, disposition=disposition, stop_reason=stop_reason)
        assert validate_record(record, "campaign-result.schema.json")["valid"] is True
    for disposition in ("COMPLETED", "running", "", "failed", None):
        assert validate_record(mutated(base, disposition=disposition), "campaign-result.schema.json")["valid"] is False
    disposition_by_stop = {
        "validation_failure": "rejected",
        "target_failure": "infrastructure_failed",
        "oracle_failure": "infrastructure_failed",
        "evidence_unreliable": "infrastructure_failed",
        "digest_conflict": "infrastructure_failed",
        "unsafe_artifact_path": "infrastructure_failed",
        "cancellation": "cancelled",
        "operator_request": "cancelled",
        "case_budget": "budget_exhausted",
        "step_budget": "budget_exhausted",
        "elapsed_budget": "budget_exhausted",
        "artifact_byte_budget": "budget_exhausted",
        "failure_budget": "budget_exhausted",
        "work_complete": "completed",
    }
    for stop_reason in TERMINAL_STOP_REASONS:
        record = mutated(
            base,
            stop_reason=stop_reason,
            disposition=disposition_by_stop[stop_reason],
        )
        assert validate_record(record, "campaign-result.schema.json")["valid"] is True
    for stop_reason in ("none", "work-complete", "WORK_COMPLETE", "", "unknown", None):
        assert validate_record(mutated(base, stop_reason=stop_reason), "campaign-result.schema.json")["valid"] is False


def test_target_capability_count_matches_the_integrated_model() -> None:
    base = VALID_RECORDS["target.schema.json"]
    capabilities = [f"capability-{index}" for index in range(65)]
    assert validate_record(
        mutated(base, capabilities=capabilities), "target.schema.json"
    )["valid"] is True


def test_campaign_result_cross_field_invariants_are_enforced() -> None:
    base = VALID_RECORDS["campaign-result.schema.json"]
    assert validate_record(base, "campaign-result.schema.json")["valid"] is True
    assert validate_record(
        mutated(base, disposition="rejected", stop_reason="work_complete"),
        "campaign-result.schema.json",
    )["valid"] is False
    assert validate_record(
        mutated(base, cases_executed=999), "campaign-result.schema.json"
    )["valid"] is False
    assert validate_record(
        mutated(base, replay_identity="0" * 64), "campaign-result.schema.json"
    )["valid"] is False


def test_campaign_result_stop_reason_excludes_none_but_case_reason_allows_it() -> None:
    base = VALID_RECORDS["campaign-result.schema.json"]
    result = validate_record(mutated(base, stop_reason="none"), "campaign-result.schema.json")
    assert result["valid"] is False
    assert "/stop_reason" in pointers(result)
    assert base["case_outcomes"][0]["reason"] == "none"
    assert validate_record(base, "campaign-result.schema.json")["valid"] is True
    outcomes = copy.deepcopy(base["case_outcomes"])
    outcomes[0]["reason"] = "work_complete"
    assert validate_record(mutated(base, case_outcomes=outcomes), "campaign-result.schema.json")["valid"] is True
    outcomes[0]["reason"] = "work complete"
    assert validate_record(mutated(base, case_outcomes=outcomes), "campaign-result.schema.json")["valid"] is False


def test_campaign_result_case_outcome_bounds() -> None:
    base = VALID_RECORDS["campaign-result.schema.json"]
    outcomes = copy.deepcopy(base["case_outcomes"])
    outcomes[0]["outcome"] = "unknown"
    assert validate_record(mutated(base, case_outcomes=outcomes), "campaign-result.schema.json")["valid"] is False
    outcomes = copy.deepcopy(base["case_outcomes"])
    outcomes[0]["disposition"] = "partial"
    assert validate_record(mutated(base, case_outcomes=outcomes), "campaign-result.schema.json")["valid"] is False
    outcomes = copy.deepcopy(base["case_outcomes"])
    outcomes[0]["usage"]["steps"] = -1
    assert validate_record(mutated(base, case_outcomes=outcomes), "campaign-result.schema.json")["valid"] is False
    outcomes = copy.deepcopy(base["case_outcomes"])
    outcomes[0]["usage"]["steps"] = True
    assert validate_record(mutated(base, case_outcomes=outcomes), "campaign-result.schema.json")["valid"] is False
    outcomes = copy.deepcopy(base["case_outcomes"])
    outcomes[0]["oracle_result"]["outcome"] = "PASS"
    assert validate_record(mutated(base, case_outcomes=outcomes), "campaign-result.schema.json")["valid"] is False
    outcomes = copy.deepcopy(base["case_outcomes"])
    outcomes[0]["oracle_result"]["evidence_digests"] = []
    assert validate_record(mutated(base, case_outcomes=outcomes), "campaign-result.schema.json")["valid"] is False
    for bad in ({}, 0, "oracle", []):
        outcomes = copy.deepcopy(base["case_outcomes"])
        outcomes[0]["oracle_result"] = bad
        assert validate_record(mutated(base, case_outcomes=outcomes), "campaign-result.schema.json")["valid"] is False
    assert validate_record(mutated(base, case_outcomes=[base["case_outcomes"][0]] * 4097), "campaign-result.schema.json")["valid"] is False


def test_campaign_result_counters_and_digests_are_bounded() -> None:
    base = VALID_RECORDS["campaign-result.schema.json"]
    for field in (
        "cases_selected",
        "cases_executed",
        "pass_count",
        "steps_used",
        "elapsed_ms_used",
        "artifact_bytes_used",
        "failure_count",
    ):
        assert validate_record(mutated(base, **{field: -1}), "campaign-result.schema.json")["valid"] is False
        assert validate_record(mutated(base, **{field: 18446744073709551616}), "campaign-result.schema.json")["valid"] is False
        assert validate_record(mutated(base, **{field: True}), "campaign-result.schema.json")["valid"] is False
    for field in (
        "campaign_digest",
        "selection_digest",
        "adapter_digest",
        "events_digest",
        "replay_identity",
        "evidence_root_digest",
    ):
        result = validate_record(mutated(base, **{field: "Z" * 64}), "campaign-result.schema.json")
        assert result["valid"] is False
        assert f"/{field}" in pointers(result)


@pytest.mark.parametrize(
    "record",
    [
        {"value": math.nan},
        {"value": math.inf},
        {1: "non-string key"},
        {"items": {1, 2, 3}},
        object(),
    ],
    ids=["nan", "inf", "int-key", "set", "unsupported-type"],
)
@pytest.mark.parametrize("schema_name", sorted(VALID_RECORDS))
def test_malformed_and_unsupported_input_is_invalid_not_raised(
    schema_name: str, record: Any
) -> None:
    result = validate_record(record, schema_name)
    assert result["valid"] is False
    assert result["status"] == "invalid"
    assert result["record_digest"] is None
    assert result["diagnostic_count"] == 1
    assert result["diagnostics"][0]["kind"] == "unsupported_input"


def test_nested_non_finite_values_are_invalid_not_raised() -> None:
    base = VALID_RECORDS["attack-case.schema.json"]
    record = mutated(base, payload=[["threshold", math.nan]])
    result = validate_record(record, "attack-case.schema.json")
    assert result["valid"] is False
    assert result["record_digest"] is None


@pytest.mark.parametrize(
    "name",
    [
        "../../../etc/passwd",
        "../campaign.schema.json",
        "schemas/core/campaign.schema.json",
        "/etc/passwd",
        "core/campaign.schema.json",
        "campaign.schema.json/../target.schema.json",
        "scenario.schema.json",
        "campaign-manifest.schema.json",
        "finding.schema.json",
        "property-catalog.schema.json",
        "unknown.schema.json",
        "campaign.schema.json\n",
        "CAMPAIGN.SCHEMA.JSON",
        "",
        ".",
        "..",
        "campaign",
    ],
)
def test_schema_selection_rejects_traversal_and_arbitrary_paths(name: str) -> None:
    with pytest.raises(SchemaSelectionError):
        validate_record(VALID_RECORDS["campaign.schema.json"], name)
    with pytest.raises(SchemaSelectionError):
        load_core_schema(name)


@pytest.mark.parametrize("name", [None, 1, b"campaign.schema.json", 0, True, ["x"], object()])
def test_schema_selection_rejects_non_string_names(name: Any) -> None:
    with pytest.raises(SchemaSelectionError):
        validate_record({}, name)
    with pytest.raises(SchemaSelectionError):
        load_core_schema(name)


def test_schema_documents_contain_only_local_references() -> None:
    for name in core_schema_names():
        document = load_core_schema(name)
        stack: list[Any] = [document]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for key, value in node.items():
                    if key in {"$ref", "$dynamicRef"}:
                        assert isinstance(value, str) and value.startswith("#"), (name, value)
                    stack.append(value)
            elif isinstance(node, list):
                stack.extend(node)


def test_core_validator_uses_draft_2020_12() -> None:
    for name in core_schema_names():
        validator = core_validator(name)
        assert validator.META_SCHEMA["$id"] == "https://json-schema.org/draft/2020-12/schema"
        assert validator.check_schema(validator.schema) is None


@pytest.mark.parametrize(
    "reference",
    [
        "http://evil.example/schema.json",
        "https://evil.example/schema.json",
        "file:///etc/passwd",
        "../../outside.schema.json#/x",
        "urn:evil",
    ],
)
def test_schema_load_rejects_a_document_with_a_non_local_reference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reference: str
) -> None:
    document = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://musicshaper.dev/adversarial-testing/ats-core-v1/campaign.schema.json",
        "type": "object",
        "properties": {"seed": {"$ref": reference}},
    }
    (tmp_path / "campaign.schema.json").write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr("adversarial_testing.schema.validation._CORE_SCHEMA_ROOT", tmp_path)
    with pytest.raises(SchemaLoadError):
        load_core_schema("campaign.schema.json")


def test_schema_load_rejects_a_non_object_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "campaign.schema.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr("adversarial_testing.schema.validation._CORE_SCHEMA_ROOT", tmp_path)
    with pytest.raises(SchemaLoadError):
        load_core_schema("campaign.schema.json")


def test_schema_load_rejects_a_missing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("adversarial_testing.schema.validation._CORE_SCHEMA_ROOT", tmp_path)
    with pytest.raises(SchemaLoadError):
        load_core_schema("campaign.schema.json")


def test_schema_load_rejects_a_non_ats_core_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    document = dict(load_core_schema("campaign.schema.json"))
    document["$id"] = "https://evil.example/campaign.schema.json"
    (tmp_path / "campaign.schema.json").write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr("adversarial_testing.schema.validation._CORE_SCHEMA_ROOT", tmp_path)
    with pytest.raises(SchemaLoadError):
        load_core_schema("campaign.schema.json")


def test_schema_load_rejects_an_invalid_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    document = dict(load_core_schema("campaign.schema.json"))
    document["properties"]["seed"] = {"type": 5}
    (tmp_path / "campaign.schema.json").write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr("adversarial_testing.schema.validation._CORE_SCHEMA_ROOT", tmp_path)
    with pytest.raises(SchemaLoadError):
        load_core_schema("campaign.schema.json")


def test_schema_load_rejects_a_symlink_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "campaign.schema.json").write_text("{}", encoding="utf-8")
    core_root = tmp_path / "core"
    core_root.mkdir()
    try:
        (core_root / "campaign.schema.json").symlink_to(outside / "campaign.schema.json")
    except (NotImplementedError, OSError) as error:
        # Unprivileged Windows hosts raise OSError with winerror 1314 (ERROR_PRIVILEGE_NOT_HELD).
        # Only the fixture construction is tolerated: once the symlink exists, the loader assertion
        # below still has to hold.
        pytest.skip(
            f"host cannot create the symlink-escape fixture "
            f"({type(error).__name__}: {error}); symlink-escape assertion not exercised"
        )
    monkeypatch.setattr("adversarial_testing.schema.validation._CORE_SCHEMA_ROOT", core_root)
    with pytest.raises(SchemaLoadError):
        load_core_schema("campaign.schema.json")


def test_diagnostics_are_structured_and_single_line() -> None:
    record = mutated(
        VALID_RECORDS["campaign.schema.json"],
        campaign_id="",
        seed=-1,
        target_profile="revision-1",
        case_digests=["Z" * 64],
    )
    result = validate_record(record, "campaign.schema.json")
    assert result["valid"] is False
    assert result["diagnostics"]
    for diagnostic in result["diagnostics"]:
        assert set(diagnostic) == {
            "field",
            "kind",
            "message",
            "pointer",
            "severity",
            "value_digest",
        }
        assert diagnostic["severity"] == "error"
        assert "\n" not in diagnostic["message"]
        assert len(diagnostic["message"]) <= MAX_MESSAGE_CHARS
        assert diagnostic["pointer"].startswith("/")
        assert diagnostic["kind"]
        if diagnostic["value_digest"] is not None:
            assert len(diagnostic["value_digest"]) == 64


def test_diagnostics_are_sorted_by_canonical_pointer() -> None:
    base = VALID_RECORDS["campaign.schema.json"]
    budgets = dict(base["budgets"])
    budgets["max_cases"] = 0
    budgets["max_steps"] = 0
    record = mutated(
        base,
        seed=-1,
        max_case_failures=-1,
        case_digests=["Z" * 64],
        budgets=budgets,
        unexpected=1,
    )
    result = validate_record(record, "campaign.schema.json")
    ordered = pointers(result)
    assert ordered == sorted(ordered)
    assert ordered[0] == "/budgets/max_cases"
    assert any(pointer.startswith("/member-") for pointer in ordered)


def test_diagnostics_are_deterministic_across_mapping_orders() -> None:
    base = VALID_RECORDS["campaign.schema.json"]
    first = mutated(base, campaign_id="", seed=-1, unexpected=1)
    second = {key: first[key] for key in sorted(first, reverse=True)}
    second["budgets"] = {
        key: first["budgets"][key] for key in sorted(first["budgets"], reverse=True)
    }
    outputs = {
        json.dumps(validate_record(first, "campaign.schema.json"), sort_keys=True),
        json.dumps(validate_record(second, "campaign.schema.json"), sort_keys=True),
    }
    assert len(outputs) == 1


def test_diagnostics_never_expose_untrusted_values_or_exception_text() -> None:
    secret = "SUPERSECRET-DO-NOT-LEAK"
    host_path = r"C:\\synthetic-profile\\test-operator\\.ssh\\id_rsa"
    base = VALID_RECORDS["campaign.schema.json"]
    result = validate_record(mutated(base, campaign_id=secret), "campaign.schema.json")
    encoded = json.dumps(result, sort_keys=True)
    assert secret not in encoded
    assert host_path not in encoded

    class HostileProjection:
        def to_canonical(self) -> Any:
            raise RuntimeError(f"{secret} {host_path}")

    projection = validate_record(HostileProjection(), "campaign.schema.json")
    encoded = json.dumps(projection, sort_keys=True)
    assert projection["valid"] is False
    assert secret not in encoded
    assert host_path not in encoded

    class HostileDescriptor:
        @property
        def to_canonical(self) -> Any:
            raise RuntimeError(f"{secret} {host_path}")

    descriptor = validate_record(HostileDescriptor(), "campaign.schema.json")
    encoded = json.dumps(descriptor, sort_keys=True)
    assert descriptor["valid"] is False
    assert secret not in encoded
    assert host_path not in encoded

    hostile_member = mutated(base, **{host_path: secret})
    member_result = validate_record(hostile_member, "campaign.schema.json")
    encoded = json.dumps(member_result, sort_keys=True)
    assert member_result["valid"] is False
    assert secret not in encoded
    assert host_path not in encoded

    pair_record = copy.deepcopy(VALID_RECORDS["attack-case.schema.json"])
    pair_record["payload"] = [[host_path, 1], [host_path, 2]]
    pair_result = validate_record(pair_record, "attack-case.schema.json")
    encoded = json.dumps(pair_result, sort_keys=True)
    assert pair_result["valid"] is False
    assert secret not in encoded
    assert host_path not in encoded

    class Hostile:
        def __repr__(self) -> str:
            return f"<Hostile {secret} {host_path}>"

    unsupported = validate_record(
        mutated(base, campaign_id=Hostile()), "campaign.schema.json"
    )
    encoded = json.dumps(unsupported, sort_keys=True)
    assert secret not in encoded
    assert host_path not in encoded


def test_structural_preflight_rejects_oversized_input_deterministically() -> None:
    base = VALID_RECORDS["campaign.schema.json"]
    record = mutated(base, campaign_id="x" * (MAX_CANONICAL_BYTES + 1))
    outputs = {
        json.dumps(validate_record(record, "campaign.schema.json"), sort_keys=True)
        for _ in range(3)
    }
    assert len(outputs) == 1
    result = validate_record(record, "campaign.schema.json")
    assert result["valid"] is False
    assert result["record_digest"] is None
    assert result["diagnostic_count"] == 1
    assert len(result["diagnostics"]) <= MAX_DIAGNOSTICS


def test_structural_preflight_counts_scalar_array_elements() -> None:
    record = mutated(
        VALID_RECORDS["event.schema.json"], payload=[None] * (MAX_NODES + 1)
    )
    result = validate_record(record, "event.schema.json")
    assert result["valid"] is False
    assert result["record_digest"] is None
    assert result["diagnostic_count"] == 1


def test_structural_preflight_stops_mapping_iteration_at_member_budget() -> None:
    class WideMapping(Mapping[str, Any]):
        def __init__(self) -> None:
            self.iterations = 0

        def __getitem__(self, key: str) -> Any:
            return 0

        def __iter__(self) -> Iterator[str]:
            for index in range(MAX_MEMBERS + 100):
                self.iterations += 1
                yield f"key-{index:06d}"

        def __len__(self) -> int:
            return MAX_MEMBERS + 100

    record = WideMapping()
    result = validate_record(record, "event.schema.json")
    assert result["valid"] is False
    assert result["record_digest"] is None
    assert record.iterations == MAX_MEMBERS + 1


def test_structural_preflight_contains_hostile_mapping_protocol_exceptions() -> None:
    secret = r"C:\synthetic-profile\test-operator\.ssh\id_rsa-SUPERSECRET"

    class IterationBomb(Mapping[str, Any]):
        def __getitem__(self, key: str) -> Any:
            return 0

        def __iter__(self) -> Iterator[str]:
            raise RuntimeError(secret)

        def __len__(self) -> int:
            return 1

    class LookupBomb(Mapping[str, Any]):
        def __getitem__(self, key: str) -> Any:
            raise RuntimeError(secret)

        def __iter__(self) -> Iterator[str]:
            yield "safe-key"

        def __len__(self) -> int:
            return 1

    for record in (IterationBomb(), LookupBomb()):
        result = validate_record(record, "event.schema.json")
        encoded = json.dumps(result, sort_keys=True)
        assert result["valid"] is False
        assert result["record_digest"] is None
        assert secret not in encoded


def test_schema_integer_bounds_match_integrated_models() -> None:
    attack_case = mutated(VALID_RECORDS["attack-case.schema.json"], seed=2**64)
    assert validate_record(attack_case, "attack-case.schema.json")["valid"] is False

    campaign = mutated(
        VALID_RECORDS["campaign.schema.json"], max_case_failures=2**80
    )
    assert validate_record(campaign, "campaign.schema.json")["valid"] is True


def test_validator_diagnostic_expansion_is_capped() -> None:
    record = dict(VALID_RECORDS["campaign.schema.json"])
    for index in range(MAX_VALIDATOR_ERRORS * 2):
        record[f"unexpected_{index:04d}"] = index
    result = validate_record(record, "campaign.schema.json")
    assert result["valid"] is False
    assert result["diagnostic_count"] <= MAX_VALIDATOR_ERRORS
    assert len(result["diagnostics"]) <= MAX_DIAGNOSTICS


def test_repeated_validation_is_byte_stable() -> None:
    record = mutated(
        VALID_RECORDS["attack-case.schema.json"], payload=[["steps_estimate"]], extra=1
    )
    outputs = {
        json.dumps(validate_record(record, "attack-case.schema.json"), sort_keys=True)
        for _ in range(5)
    }
    assert len(outputs) == 1


def test_diagnostics_are_bounded_and_report_truncation() -> None:
    record = dict(VALID_RECORDS["campaign.schema.json"])
    for index in range(MAX_DIAGNOSTICS + 20):
        record[f"unexpected_{index:03d}"] = index
    result = validate_record(record, "campaign.schema.json")
    assert result["valid"] is False
    assert len(result["diagnostics"]) == MAX_DIAGNOSTICS
    assert result["diagnostics_truncated"] is True
    assert result["diagnostic_count"] > MAX_DIAGNOSTICS


def test_long_messages_are_truncated_to_one_line() -> None:
    record = mutated(VALID_RECORDS["campaign.schema.json"], campaign_id="x" * 5000)
    result = validate_record(record, "campaign.schema.json")
    message = result["diagnostics"][0]["message"]
    assert len(message) <= MAX_MESSAGE_CHARS
    assert "\n" not in message


def test_deep_pointers_are_bounded() -> None:
    record = mutated(VALID_RECORDS["attack-case.schema.json"], payload=[["deep", nested(17)]])
    result = validate_record(record, "attack-case.schema.json")
    assert result["valid"] is False
    assert result["diagnostics"]
    for diagnostic in result["diagnostics"]:
        assert diagnostic["pointer"].count("/") <= MAX_PATH_SEGMENTS
        assert all(len(segment) <= 64 for segment in diagnostic["pointer"].split("/"))


def test_batch_validation_reports_per_record_results() -> None:
    valid = VALID_RECORDS["campaign.schema.json"]
    invalid = mutated(valid, campaign_id="")
    batch = validate_records([valid, invalid], "campaign.schema.json")
    assert batch["valid"] is False
    assert batch["status"] == "invalid"
    assert batch["record_count"] == 2
    assert batch["invalid_count"] == 1
    assert [result["valid"] for result in batch["results"]] == [True, False]
    assert batch["schema_name"] == "campaign.schema.json"
    assert batch["batch_digest"] == canonical_digest(
        [result["record_digest"] for result in batch["results"]]
    )


def test_batch_validation_accepts_an_empty_batch() -> None:
    batch = validate_records([], "campaign.schema.json")
    assert batch["valid"] is True
    assert batch["status"] == "valid"
    assert batch["record_count"] == 0
    assert batch["invalid_count"] == 0
    assert batch["results"] == []


def test_batch_validation_is_bounded_and_typed() -> None:
    valid = VALID_RECORDS["campaign.schema.json"]
    with pytest.raises(ValueError, match="limited to"):
        validate_records([valid] * (MAX_RECORDS + 1), "campaign.schema.json")
    with pytest.raises(TypeError):
        validate_records(valid, "campaign.schema.json")
    with pytest.raises(TypeError):
        validate_records("campaign", "campaign.schema.json")


def test_batch_validation_rejects_unallowlisted_schema() -> None:
    with pytest.raises(SchemaSelectionError):
        validate_records([], "../campaign.schema.json")


def test_validation_introduces_no_network_or_reference_resolution() -> None:
    base = VALID_RECORDS["attack-case.schema.json"]
    record = mutated(base, payload=[["ref", {"$ref": "http://evil.example/schema.json"}]])
    assert validate_record(record, "attack-case.schema.json")["valid"] is True
    hostile = {"$ref": "http://evil.example/schema.json"}
    result = validate_record(hostile, "campaign.schema.json")
    assert result["valid"] is False
    assert "additionalProperties" in kinds(result)
    assert "$ref" not in json.dumps(result, sort_keys=True)
