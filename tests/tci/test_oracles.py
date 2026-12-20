"""Evidence-binding and outcome tests for the pure TCI mechanical oracle."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from adversarial_testing.campaign.models import OracleOutcome
from adversarial_testing.schema.canonical import canonical_bytes, canonical_digest
from adversarial_testing.tci.oracles import evaluate_oracle

ROOT = Path(__file__).resolve().parents[2]
REQUEST = json.loads((ROOT / "tests/fixtures/tci/valid-request.json").read_text())
RESULT = json.loads((ROOT / "tests/fixtures/tci/valid-result.json").read_text())
CANDIDATE_REQUEST = json.loads(
    (ROOT / "tests/fixtures/tci/valid-request-v1.0.1-candidate.json").read_text()
)
CANDIDATE_RESULT = json.loads(
    (ROOT / "tests/fixtures/tci/valid-result-v1.0.1-candidate.json").read_text()
)
REQUEST_SCHEMA = json.loads(
    (ROOT / "schemas/tci/virtual-time-request.schema.json").read_text()
)
RESULT_SCHEMA = json.loads(
    (ROOT / "schemas/tci/virtual-time-result.schema.json").read_text()
)
CANDIDATE_REQUEST_SCHEMA = json.loads(
    (ROOT / "schemas/tci/virtual-time-request-v1.0.1-candidate.schema.json").read_text()
)
CANDIDATE_RESULT_SCHEMA = json.loads(
    (ROOT / "schemas/tci/virtual-time-result-v1.0.1-candidate.schema.json").read_text()
)
EVIDENCE = ("1" * 64, "0" * 64)
EXPECTATION = {
    "process_disposition": "exited",
    "run_outcome": "completed",
    "final_state": "running",
    "fault_reason": "none",
    "input_results": ["accepted"] * 4,
}


def _documents(
    request_source: dict[str, Any] = REQUEST, result_source: dict[str, Any] = RESULT
) -> tuple[dict[str, Any], dict[str, Any]]:
    request = copy.deepcopy(request_source)
    result = copy.deepcopy(result_source)
    result["identity"]["request_digest"] = canonical_digest(request)
    return request, result


def _evaluate(
    request: object,
    result: object,
    expectation: object = EXPECTATION,
    evidence: tuple[str, ...] = EVIDENCE,
    request_schema: dict[str, Any] = REQUEST_SCHEMA,
    result_schema: dict[str, Any] = RESULT_SCHEMA,
) -> Any:
    scenario = request["scenario"] if isinstance(request, dict) and "scenario" in request else {}
    return evaluate_oracle(
        scenario=scenario,
        expectation=expectation,
        request=request,
        result=result,
        retained_evidence_digests=evidence,
        request_schema=request_schema,
        result_schema=result_schema,
    )


def test_exact_complete_bound_evidence_passes_and_orders_evidence() -> None:
    request, result = _documents()
    oracle = _evaluate(request, result)
    assert oracle.outcome is OracleOutcome.PASS
    assert oracle.evidence_digests == tuple(sorted(EVIDENCE))
    assert oracle.explanation == "tci.pass"


def test_changed_expectation_is_violation_not_oracle_error() -> None:
    request, result = _documents()
    expectation = copy.deepcopy(EXPECTATION)
    expectation["final_state"] = "holding"
    oracle = _evaluate(request, result, expectation)
    assert oracle.outcome is OracleOutcome.VIOLATION
    assert oracle.explanation == "tci.violation.expectation"


@pytest.mark.parametrize("evidence", [(), ("not-a-digest",), ("0" * 64, "0" * 64)])
def test_missing_evidence_never_passes_and_malformed_evidence_fails_closed(
    evidence: tuple[str, ...],
) -> None:
    request, result = _documents()
    oracle = _evaluate(request, result, evidence=evidence)
    expected = OracleOutcome.INSUFFICIENT_EVIDENCE if not evidence else OracleOutcome.ORACLE_ERROR
    assert oracle.outcome is expected


def test_incomplete_capture_is_insufficient_evidence() -> None:
    request, result = _documents()
    result["evidence_completeness"] = "incomplete"
    result["evidence"]["capture"]["control_complete"] = False
    oracle = _evaluate(request, result)
    assert oracle.outcome is OracleOutcome.INSUFFICIENT_EVIDENCE


def test_identity_mismatch_is_oracle_error() -> None:
    request, result = _documents()
    result["identity"]["request_id"] = "different-request"
    assert _evaluate(request, result).outcome is OracleOutcome.ORACLE_ERROR


@pytest.mark.parametrize(
    "mutate",
    [
        lambda result: result["evidence"]["input_telemetry"][1].update(sequence=7),
        lambda result: result["run"].update(delivered_command_count=3),
        lambda result: result["evidence"]["control_telemetry"].reverse(),
    ],
)
def test_telemetry_gaps_reordering_and_count_mismatch_are_oracle_errors(mutate: Any) -> None:
    request, result = _documents()
    mutate(result)
    assert _evaluate(request, result).outcome is OracleOutcome.ORACLE_ERROR


def test_normal_exit_and_complete_capture_alone_do_not_pass() -> None:
    request, result = _documents()
    result["run"]["outcome"] = "completed"
    expectation = copy.deepcopy(EXPECTATION)
    expectation["input_results"][0] = "rejected_interval_too_small"
    assert _evaluate(request, result, expectation).outcome is OracleOutcome.VIOLATION


def test_schema_invalid_and_terminal_contradiction_fail_closed() -> None:
    request, result = _documents()
    result["run"]["outcome"] = "faulted"
    result["run"]["final_state"] = "running"
    assert _evaluate(request, result).outcome is OracleOutcome.ORACLE_ERROR


def test_permissive_or_modified_schema_cannot_replace_the_frozen_contract() -> None:
    request, result = _documents()
    oracle = evaluate_oracle(
        scenario=request["scenario"],
        expectation=EXPECTATION,
        request=request,
        result=result,
        retained_evidence_digests=EVIDENCE,
        request_schema={},
        result_schema=RESULT_SCHEMA,
    )
    assert oracle.outcome is OracleOutcome.ORACLE_ERROR
    assert oracle.explanation == "tci.error.schema_binding"


def test_scenario_binding_is_exact() -> None:
    request, result = _documents()
    foreign = copy.deepcopy(request)
    foreign["scenario"]["scenario_id"] = "different-scenario"
    result["identity"]["request_digest"] = canonical_digest(foreign)
    oracle = evaluate_oracle(
        scenario=request["scenario"],
        expectation=EXPECTATION,
        request=foreign,
        result=result,
        retained_evidence_digests=EVIDENCE,
        request_schema=REQUEST_SCHEMA,
        result_schema=RESULT_SCHEMA,
    )
    assert oracle.outcome is OracleOutcome.ORACLE_ERROR


def test_insertion_order_equivalence_produces_identical_oracle_result() -> None:
    request, result = _documents()
    first = _evaluate(request, result)
    reversed_request = dict(reversed(list(request.items())))
    reversed_result = dict(reversed(list(result.items())))
    second = _evaluate(reversed_request, reversed_result)
    assert canonical_bytes(first.to_canonical()) == canonical_bytes(second.to_canonical())


# ---------------------------------------------------------------------------
# Dual schema-digest pairs selected from the validated target identity
# ---------------------------------------------------------------------------


def test_candidate_pair_binds_its_own_schema_pair() -> None:
    request, result = _documents(CANDIDATE_REQUEST, CANDIDATE_RESULT)
    oracle = _evaluate(request, result, request_schema=CANDIDATE_REQUEST_SCHEMA,
                       result_schema=CANDIDATE_RESULT_SCHEMA)
    assert oracle.outcome is OracleOutcome.PASS
    assert oracle.explanation == "tci.pass"


def test_unknown_target_identity_selects_no_schema_pair() -> None:
    request, result = _documents(CANDIDATE_REQUEST, CANDIDATE_RESULT)
    request["target_id"] = "tci-virtual-time-v9.9.9"
    result["identity"]["target_id"] = "tci-virtual-time-v9.9.9"
    oracle = _evaluate(request, result, request_schema=CANDIDATE_REQUEST_SCHEMA,
                       result_schema=CANDIDATE_RESULT_SCHEMA)
    assert oracle.outcome is OracleOutcome.ORACLE_ERROR
    assert oracle.explanation == "tci.error.profile"


@pytest.mark.parametrize(
    "swap",
    [
        ("published_request_with_candidate_schemas", "request"),
        ("candidate_request_with_published_schemas", "result"),
    ],
)
def test_mixed_request_and_result_schema_pairs_fail_closed(swap: str) -> None:
    if swap == "request":
        request, result = _documents()
        schemas: dict[str, Any] = {
            "request_schema": CANDIDATE_REQUEST_SCHEMA,
            "result_schema": CANDIDATE_RESULT_SCHEMA,
        }
    else:
        request, result = _documents(CANDIDATE_REQUEST, CANDIDATE_RESULT)
        schemas = {"request_schema": REQUEST_SCHEMA, "result_schema": RESULT_SCHEMA}
    oracle = _evaluate(request, result, **schemas)
    assert oracle.outcome is OracleOutcome.ORACLE_ERROR
    assert oracle.explanation == "tci.error.schema_binding"


def test_one_member_of_a_mixed_pair_is_enough_to_fail_closed() -> None:
    request, result = _documents(CANDIDATE_REQUEST, CANDIDATE_RESULT)
    oracle = _evaluate(
        request,
        result,
        request_schema=CANDIDATE_REQUEST_SCHEMA,
        result_schema=RESULT_SCHEMA,
    )
    assert oracle.outcome is OracleOutcome.ORACLE_ERROR
    assert oracle.explanation == "tci.error.schema_binding"


def test_candidate_request_with_published_identity_result_fails_closed() -> None:
    request, _ = _documents(CANDIDATE_REQUEST, CANDIDATE_RESULT)
    _, published = _documents()
    result = copy.deepcopy(published)
    result["identity"]["request_digest"] = canonical_digest(request)
    oracle = _evaluate(
        request,
        result,
        request_schema=CANDIDATE_REQUEST_SCHEMA,
        result_schema=CANDIDATE_RESULT_SCHEMA,
    )
    assert oracle.outcome is OracleOutcome.ORACLE_ERROR
    assert oracle.explanation in {"tci.error.schema", "tci.error.identity"}


@pytest.mark.parametrize("member", ["target_id", "profile_digest", "target_commit", "build_id"])
def test_candidate_identity_member_substitution_fails_closed(member: str) -> None:
    request, result = _documents(CANDIDATE_REQUEST, CANDIDATE_RESULT)
    published_identity = RESULT["identity"]
    result["identity"][member] = published_identity[member]
    oracle = _evaluate(
        request,
        result,
        request_schema=CANDIDATE_REQUEST_SCHEMA,
        result_schema=CANDIDATE_RESULT_SCHEMA,
    )
    assert oracle.outcome is OracleOutcome.ORACLE_ERROR


def test_modified_candidate_schema_bytes_cannot_validate_anything() -> None:
    request, result = _documents(CANDIDATE_REQUEST, CANDIDATE_RESULT)
    relaxed = copy.deepcopy(CANDIDATE_REQUEST_SCHEMA)
    relaxed["$defs"]["build"]["properties"]["build_id"]["const"] = (
        "tci-1.0.0-msvc19.50-x64-release-observed"
    )
    oracle = _evaluate(
        request,
        result,
        request_schema=relaxed,
        result_schema=CANDIDATE_RESULT_SCHEMA,
    )
    assert oracle.outcome is OracleOutcome.ORACLE_ERROR
    assert oracle.explanation == "tci.error.schema_binding"
