"""Pure, evidence-bound mechanical oracle for the pinned TCI contract."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final, cast

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from jsonschema.exceptions import SchemaError  # type: ignore[import-untyped]

from adversarial_testing.campaign.models import OracleOutcome, OracleResult
from adversarial_testing.schema.canonical import canonical_digest

ORACLE_ID: Final = "tci-virtual-time-mechanical"
ORACLE_VERSION: Final = "1.0"
MAX_RETAINED_EVIDENCE: Final = 64
REQUEST_SCHEMA_DIGEST: Final = (
    "c2142dd31fde842fe80b04ec29380cbd1fb7930cd160d65b4901f2843cdbbe16"
)
RESULT_SCHEMA_DIGEST: Final = (
    "7dafa483e9e4a994bd15aa8940e410e597ead7a7bf6242ad3eafcf75073b6b30"
)
CANDIDATE_REQUEST_SCHEMA_DIGEST: Final = (
    "46a49fd17a68f3419984563f99c44df778bd57b8597203982be38d040b6239f6"
)
CANDIDATE_RESULT_SCHEMA_DIGEST: Final = (
    "0048718c6e51b70a7a12bf2616b229cec8b59d54946fbd8b96f49c95c9fcae56"
)
#: The closed allowlist of exact request/result schema-digest pairs. The pair is selected only
#: from the request's validated target identity, so a mixed pair, a modified schema, or an
#: arbitrary caller-supplied identity can never bind.
SCHEMA_PAIRS_BY_TARGET_ID: Final = {
    "tci-virtual-time-v1.0.0": (REQUEST_SCHEMA_DIGEST, RESULT_SCHEMA_DIGEST),
    "tci-virtual-time-v1.0.1-candidate": (
        CANDIDATE_REQUEST_SCHEMA_DIGEST,
        CANDIDATE_RESULT_SCHEMA_DIGEST,
    ),
}
_INVALID_CASE_DIGEST: Final = canonical_digest({"invalid_tci_scenario": True})
_EXPECTATION_KEYS: Final = frozenset(
    {"process_disposition", "run_outcome", "final_state", "fault_reason", "input_results"}
)
_INPUT_RESULTS: Final = frozenset(
    {
        "accepted",
        "rejected_position_not_finite",
        "rejected_position_out_of_range",
        "rejected_duplicate_or_out_of_order",
        "rejected_interval_too_small",
        "rejected_excessive_sender_gap",
        "rejected_buffer_full",
    }
)


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _case_digest(scenario: object) -> str:
    try:
        return canonical_digest(scenario)
    except (TypeError, ValueError):
        return _INVALID_CASE_DIGEST


def _oracle_result(
    scenario: object,
    outcome: OracleOutcome,
    reason_code: str,
    evidence: tuple[str, ...] = (),
) -> OracleResult:
    return OracleResult(
        oracle_id=ORACLE_ID,
        oracle_version=ORACLE_VERSION,
        case_digest=_case_digest(scenario),
        outcome=outcome,
        evidence_digests=evidence,
        explanation=reason_code,
    )


def _normalize_evidence(values: Sequence[str]) -> tuple[str, ...] | None:
    if isinstance(values, (str, bytes)) or len(values) > MAX_RETAINED_EVIDENCE:
        return None
    normalized = tuple(values)
    if any(not _is_digest(value) for value in normalized):
        return None
    if len(set(normalized)) != len(normalized):
        return None
    return tuple(sorted(normalized))


def _schema_valid(instance: object, schema: Mapping[str, Any]) -> bool:
    try:
        Draft202012Validator.check_schema(schema)
        errors = Draft202012Validator(schema).iter_errors(instance)
        return next(errors, None) is None
    except (SchemaError, TypeError, ValueError):
        return False


def _frozen_schemas_bound(
    request_schema: Mapping[str, Any],
    result_schema: Mapping[str, Any],
    expected: tuple[str, str],
) -> bool:
    try:
        return (
            canonical_digest(request_schema) == expected[0]
            and canonical_digest(result_schema) == expected[1]
        )
    except (TypeError, ValueError):
        return False


def _valid_expectation(value: object) -> bool:
    if not isinstance(value, Mapping) or set(value) != _EXPECTATION_KEYS:
        return False
    results = value.get("input_results")
    return (
        value.get("process_disposition") == "exited"
        and isinstance(value.get("run_outcome"), str)
        and isinstance(value.get("final_state"), str)
        and isinstance(value.get("fault_reason"), str)
        and isinstance(results, list)
        and len(results) <= 4096
        and all(result in _INPUT_RESULTS for result in results)
    )


def _identity_bound(request: Mapping[str, Any], result: Mapping[str, Any]) -> bool:
    identity = result.get("identity")
    target = request.get("target")
    build = request.get("build")
    executable = request.get("executable")
    if not all(isinstance(value, Mapping) for value in (identity, target, build, executable)):
        return False
    assert isinstance(identity, Mapping)
    assert isinstance(target, Mapping)
    assert isinstance(build, Mapping)
    assert isinstance(executable, Mapping)
    return (
        result.get("identity_status") == "request_bound"
        and identity.get("request_id") == request.get("request_id")
        and identity.get("request_digest") == canonical_digest(request)
        and identity.get("target_id") == request.get("target_id")
        and identity.get("profile_digest") == request.get("profile_digest")
        and identity.get("target_commit") == target.get("commit")
        and identity.get("build_id") == build.get("build_id")
        and identity.get("executable_digest") == executable.get("executable_digest")
    )


def _process_reconciled(result: Mapping[str, Any]) -> bool:
    process = result.get("process")
    disposition = result.get("process_disposition")
    if not isinstance(process, Mapping):
        return False
    termination = process.get("termination")
    exit_code = process.get("exit_code")
    if disposition == "exited":
        return (
            process.get("started") is True
            and termination in {"normal_exit", "nonzero_exit"}
            and isinstance(exit_code, int)
            and not isinstance(exit_code, bool)
        )
    if disposition in {"timed_out", "cancelled", "output_limit_exceeded", "adapter_failure"}:
        return process.get("started") is True and exit_code is None
    return disposition in {"request_rejected", "launch_failed"} and process.get("started") is False


def _contiguous(records: object) -> bool:
    if not isinstance(records, list):
        return False
    return all(
        isinstance(record, Mapping) and record.get("sequence") == index
        for index, record in enumerate(records)
    )


def _complete_evidence_valid(result: Mapping[str, Any]) -> bool:
    process = result.get("process")
    run = result.get("run")
    evidence = result.get("evidence")
    if not all(isinstance(value, Mapping) for value in (process, run, evidence)):
        return False
    assert isinstance(process, Mapping)
    assert isinstance(run, Mapping)
    assert isinstance(evidence, Mapping)
    stdout = process.get("stdout")
    capture = evidence.get("capture")
    inputs = evidence.get("input_telemetry")
    controls = evidence.get("control_telemetry")
    if not isinstance(stdout, Mapping) or not isinstance(capture, Mapping):
        return False
    if not _contiguous(inputs) or not _contiguous(controls):
        return False
    assert isinstance(inputs, list)
    assert isinstance(controls, list)
    return (
        result.get("process_disposition") == "exited"
        and process.get("termination") == "normal_exit"
        and process.get("exit_code") == 0
        and stdout.get("complete") is True
        and stdout.get("parsed") is True
        and capture.get("input_complete") is True
        and capture.get("control_complete") is True
        and run.get("dropped_input_telemetry_count") == 0
        and run.get("dropped_control_telemetry_count") == 0
        and run.get("delivered_command_count") == len(inputs)
        and run.get("controller_tick_count") == len(controls)
    )


def _expectation_satisfied(expectation: Mapping[str, Any], result: Mapping[str, Any]) -> bool:
    run = result["run"]
    evidence = result["evidence"]
    assert isinstance(run, Mapping)
    assert isinstance(evidence, Mapping)
    inputs = evidence["input_telemetry"]
    assert isinstance(inputs, list)
    observed_results = [record["result"] for record in inputs]
    return cast(
        bool,
        result.get("process_disposition") == expectation["process_disposition"]
        and run.get("outcome") == expectation["run_outcome"]
        and run.get("final_state") == expectation["final_state"]
        and run.get("fault_reason") == expectation["fault_reason"]
        and observed_results == expectation["input_results"],
    )


def evaluate_oracle(
    *,
    scenario: object,
    expectation: object,
    request: object,
    result: object,
    retained_evidence_digests: Sequence[str],
    request_schema: Mapping[str, Any],
    result_schema: Mapping[str, Any],
) -> OracleResult:
    """Classify one explicit in-memory TCI request/result pair without I/O."""
    evidence = _normalize_evidence(retained_evidence_digests)
    if evidence is None:
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.evidence_digests")
    if not isinstance(request, Mapping) or not isinstance(result, Mapping):
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.document_type")
    target_id = request.get("target_id")
    expected_pair = (
        SCHEMA_PAIRS_BY_TARGET_ID.get(target_id) if isinstance(target_id, str) else None
    )
    if expected_pair is None:
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.profile")
    if not _frozen_schemas_bound(request_schema, result_schema, expected_pair):
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.schema_binding")
    if not _schema_valid(request, request_schema) or not _schema_valid(result, result_schema):
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.schema")
    if request.get("scenario") != scenario:
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.scenario_binding")
    if not _valid_expectation(expectation):
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.expectation")
    if not _identity_bound(request, result):
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.identity")
    if not _process_reconciled(result):
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.process")
    completeness = result.get("evidence_completeness")
    if completeness != "complete" or not evidence:
        return _oracle_result(
            scenario,
            OracleOutcome.INSUFFICIENT_EVIDENCE,
            "tci.insufficient.evidence",
            evidence,
        )
    if not _complete_evidence_valid(result):
        return _oracle_result(scenario, OracleOutcome.ORACLE_ERROR, "tci.error.telemetry", evidence)
    assert isinstance(expectation, Mapping)
    if not _expectation_satisfied(expectation, result):
        return _oracle_result(scenario, OracleOutcome.VIOLATION, "tci.violation.expectation", evidence)
    return _oracle_result(scenario, OracleOutcome.PASS, "tci.pass", evidence)

