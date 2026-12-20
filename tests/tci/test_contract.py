"""Contract tests for the pinned TCI virtual-time process boundary."""

from __future__ import annotations

import copy
import itertools
import json
import math
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, validators

from adversarial_testing.schema.canonical import canonical_digest

ROOT = Path(__file__).resolve().parents[2]
REQUEST_SCHEMA_PATH = ROOT / "schemas" / "tci" / "virtual-time-request.schema.json"
RESULT_SCHEMA_PATH = ROOT / "schemas" / "tci" / "virtual-time-result.schema.json"
PROFILE_PATH = ROOT / "config" / "tci" / "v1.0.0.json"
REQUEST_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "tci" / "valid-request.json"
RESULT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "tci" / "valid-result.json"
CONTRACT_PATH = ROOT / "docs" / "contracts" / "tci-process-v1.md"
BUILD_PATH = ROOT / "docs" / "operations" / "TCI_BUILD_M3.md"

PINNED_COMMIT = "bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87"
PINNED_BUILD = "tci-1.0.0-msvc19.50-x64-release-observed"
PROFILE_DIGEST = "3fc9e38ce3610bdd6a67a787eccc61ef2cee1734e4b0ebf4b7908c84be985820"
EMPTY_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
MAX_COMMANDS = 4096
MAX_OFFSET_NS = 1_000_000_000_000
MAX_CUMULATIVE_NS = MAX_COMMANDS * MAX_OFFSET_NS
MAX_CONTROLLER_NS = 4_000_000_000_000_000
TRAJECTORY_REASONS = (
    "trajectory_configuration_failed",
    "trajectory_position_limit_exceeded",
    "trajectory_velocity_limit_exceeded",
    "trajectory_acceleration_limit_exceeded",
    "trajectory_jerk_limit_exceeded",
    "trajectory_evaluation_failed",
)


def _strict_integer(checker: object, instance: object) -> bool:
    del checker
    return isinstance(instance, int) and not isinstance(instance, bool)


def _finite_number(checker: object, instance: object) -> bool:
    del checker
    return (
        isinstance(instance, (int, float))
        and not isinstance(instance, bool)
        and math.isfinite(instance)
    )


STRICT_TYPES = (
    Draft202012Validator.TYPE_CHECKER.redefine("integer", _strict_integer).redefine(
        "number", _finite_number
    )
)
StrictValidator = validators.extend(Draft202012Validator, type_checker=STRICT_TYPES)


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def _validator(path: Path) -> Draft202012Validator:
    schema = _load(path)
    Draft202012Validator.check_schema(schema)
    return StrictValidator(schema)


def _request() -> dict[str, Any]:
    return _load(REQUEST_FIXTURE_PATH)


def _result() -> dict[str, Any]:
    return _load(RESULT_FIXTURE_PATH)


def _accept(validator: Draft202012Validator, value: Any) -> None:
    assert list(validator.iter_errors(value)) == []


def _reject(validator: Draft202012Validator, value: Any) -> None:
    assert list(validator.iter_errors(value))


def _set(value: dict[str, Any], path: tuple[str | int, ...], replacement: Any) -> dict[str, Any]:
    candidate = copy.deepcopy(value)
    node: Any = candidate
    for part in path[:-1]:
        node = node[part]
    node[path[-1]] = replacement
    return candidate


def _drop(value: dict[str, Any], path: tuple[str | int, ...]) -> dict[str, Any]:
    candidate = copy.deepcopy(value)
    node: Any = candidate
    for part in path[:-1]:
        node = node[part]
    del node[path[-1]]
    return candidate


def _object_paths(value: Any, path: tuple[str | int, ...] = ()) -> Iterator[tuple[str | int, ...]]:
    if isinstance(value, dict):
        yield path
        for key, child in value.items():
            yield from _object_paths(child, (*path, key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _object_paths(child, (*path, index))


def _references_are_local(value: Any) -> bool:
    if isinstance(value, dict):
        reference = value.get("$ref")
        return (
            (reference is None or (isinstance(reference, str) and reference.startswith("#/$defs/")))
            and all(_references_are_local(child) for child in value.values())
        )
    if isinstance(value, list):
        return all(_references_are_local(child) for child in value)
    return True


def _request_semantic_errors(request: dict[str, Any]) -> tuple[str, ...]:
    """Exact predicates the adapter must run after schema validation."""
    errors: list[str] = []
    scenario = request["scenario"]
    start = scenario["controller_start"]["ns"]
    end = scenario["controller_end"]["ns"]
    offsets = [command["delivery"]["offset_ns"] for command in scenario["commands"]]
    cumulative = sum(offsets)
    if start > end:
        errors.append("controller_range_invalid")
    if cumulative > MAX_CUMULATIVE_NS or start + cumulative > MAX_CONTROLLER_NS + MAX_CUMULATIVE_NS:
        errors.append("delivery_sum_overflow")
    config = scenario["interpolator"]["configuration"]
    if config["minimum_message_interval_ns"] + config["sender_interval_margin_ns"] > 2_000_000_000_000:
        errors.append("sender_interval_overflow")
    if config["hold_timeout_ns"] + config["fault_timeout_margin_ns"] > 2_000_000_000_000:
        errors.append("fault_timeout_overflow")
    for index, joint in enumerate(scenario["interpolator"]["joint_limits"]):
        for degree in ("position", "velocity", "acceleration", "jerk"):
            if joint[degree]["minimum"] > joint[degree]["maximum"]:
                errors.append(f"joint_limit_order:{index}:{degree}")
    return tuple(errors)


def _result_semantic_errors(
    result: dict[str, Any], request: dict[str, Any]
) -> tuple[str, ...]:
    """Exact request binding, completeness, and exit reconciliation predicates."""
    errors: list[str] = []
    identity = result["identity"]
    expected_identity = {
        "request_id": request["request_id"],
        "request_digest": canonical_digest(request),
        "profile_digest": request["profile_digest"],
        "target_id": request["target_id"],
        "target_commit": request["target"]["commit"],
        "build_id": request["build"]["build_id"],
        "executable_digest": request["executable"]["executable_digest"],
    }
    for field, expected in expected_identity.items():
        if identity[field] != expected:
            errors.append(f"request_binding_mismatch:{field}")

    process = result["process"]
    run = result.get("run")
    evidence = result.get("evidence")
    completeness = result["evidence_completeness"]

    if run is not None and (
        process["termination"] != "normal_exit"
        or process["exit_code"] != 0
        or not process["stdout"]["complete"]
        or not process["stdout"]["parsed"]
    ):
        errors.append("process_harness_contradiction")

    if completeness == "complete":
        assert run is not None and evidence is not None
        inputs = evidence["input_telemetry"]
        controls = evidence["control_telemetry"]
        if [sample["sequence"] for sample in inputs] != list(range(len(inputs))):
            errors.append("input_sequence_gap")
        if [sample["sequence"] for sample in controls] != list(range(len(controls))):
            errors.append("control_sequence_gap")
        if len(inputs) != run["delivered_command_count"]:
            errors.append("input_evidence_count_mismatch")
        if len(controls) != run["controller_tick_count"]:
            errors.append("control_evidence_count_mismatch")

    if completeness == "incomplete" and evidence is not None and run is not None:
        capture = evidence["capture"]
        has_loss = (
            not capture["input_complete"]
            or not capture["control_complete"]
            or run["dropped_input_telemetry_count"] > 0
            or run["dropped_control_telemetry_count"] > 0
        )
        if not has_loss:
            errors.append("incomplete_without_loss")
    if run is not None and evidence is not None:
        inputs = evidence["input_telemetry"]
        controls = evidence["control_telemetry"]
        early = run["outcome"] in {
            "invalid_controller_range",
            "invalid_controller_period",
            "delivery_times_out_of_order",
            "controller_tick_limit_exceeded",
        }
        if early:
            if inputs or controls:
                errors.append("early_return_has_telemetry")
        elif not controls:
            errors.append("executed_run_missing_terminal_control")
        else:
            final = controls[-1]
            if final["state"] != run["final_state"]:
                errors.append("terminal_state_mismatch")
            if final["fault_reason"] != run["fault_reason"]:
                errors.append("terminal_fault_mismatch")
            if run["outcome"] == "completed" and (
                final["result"] == "faulted"
                or final["state"] == "faulted"
                or final["fault_reason"] != "none"
            ):
                errors.append("completed_terminal_fault")
            if run["outcome"] == "faulted" and (
                final["result"] != "faulted"
                or final["state"] != "faulted"
                or final["fault_reason"] == "none"
            ):
                errors.append("faulted_terminal_not_faulted")
    return tuple(errors)


def _oracle_evidence_class(result: dict[str, Any], request: dict[str, Any]) -> str:
    if result["evidence_completeness"] != "complete":
        return "insufficient_evidence"
    return (
        "mechanically_evaluable"
        if not _result_semantic_errors(result, request)
        else "invalid"
    )


@pytest.mark.parametrize("path", [REQUEST_SCHEMA_PATH, RESULT_SCHEMA_PATH])
def test_schemas_are_valid_self_contained_draft_2020_12(path: Path) -> None:
    schema = _load(path)
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert _references_are_local(schema)


def test_valid_fixtures_pass_schema_and_semantic_validation() -> None:
    request = _request()
    result = _result()
    _accept(_validator(REQUEST_SCHEMA_PATH), request)
    _accept(_validator(RESULT_SCHEMA_PATH), result)
    assert _request_semantic_errors(request) == ()
    assert _result_semantic_errors(result, request) == ()


def test_result_binds_exact_request_profile_target_build_and_executable() -> None:
    request = _request()
    result = _result()
    identity = result["identity"]
    assert identity["request_digest"] == canonical_digest(request)
    assert identity["request_id"] == request["request_id"]
    assert identity["profile_digest"] == request["profile_digest"] == PROFILE_DIGEST
    assert identity["target_commit"] == request["target"]["commit"] == PINNED_COMMIT
    assert identity["build_id"] == request["build"]["build_id"] == PINNED_BUILD
    assert identity["executable_digest"] == request["executable"]["executable_digest"]
    assert _result_semantic_errors(result, request) == ()


@pytest.mark.parametrize(
    ("field", "replacement", "schema_valid"),
    [
        ("request_id", "tci-vt-req-different", True),
        ("request_digest", "1" * 64, True),
        ("profile_digest", "2" * 64, False),
        ("target_id", "tci-virtual-time-different", False),
        ("target_commit", "3" * 40, False),
        ("build_id", "tci-different-build", False),
        ("executable_digest", "4" * 64, True),
    ],
)
def test_result_identity_rejects_cross_document_mismatch(
    field: str, replacement: str, schema_valid: bool
) -> None:
    request = _request()
    result = _result()
    result["identity"][field] = replacement
    if schema_valid:
        _accept(_validator(RESULT_SCHEMA_PATH), result)
    else:
        _reject(_validator(RESULT_SCHEMA_PATH), result)
    assert _result_semantic_errors(result, request) == (
        f"request_binding_mismatch:{field}",
    )
    assert _oracle_evidence_class(result, request) == "invalid"


def test_profile_digest_is_exact_canonical_identity() -> None:
    assert canonical_digest(_load(PROFILE_PATH)) == PROFILE_DIGEST
    assert _request()["profile_digest"] == PROFILE_DIGEST


@pytest.mark.parametrize(
    "path,replacement",
    [
        (("profile_digest",), EMPTY_DIGEST),
        (("target", "commit"), "0" * 40),
        (("build", "build_id"), "other-build"),
        (("build", "compiler_id"), "other-compiler"),
        (("target_id",), "other-target"),
    ],
)
def test_request_rejects_pinned_identity_substitution(
    path: tuple[str, ...], replacement: Any
) -> None:
    _reject(_validator(REQUEST_SCHEMA_PATH), _set(_request(), path, replacement))


@pytest.mark.parametrize(
    "path,replacement",
    [
        (("identity", "profile_digest"), EMPTY_DIGEST),
        (("identity", "target_commit"), "0" * 40),
        (("identity", "build_id"), "other-build"),
        (("identity", "target_id"), "other-target"),
    ],
)
def test_result_rejects_pinned_identity_substitution(
    path: tuple[str, ...], replacement: Any
) -> None:
    _reject(_validator(RESULT_SCHEMA_PATH), _set(_result(), path, replacement))


@pytest.mark.parametrize(
    "path,factory",
    [
        (REQUEST_SCHEMA_PATH, _request),
        (RESULT_SCHEMA_PATH, _result),
    ],
)
def test_every_fixture_object_rejects_unknown_members(path: Path, factory: Any) -> None:
    validator = _validator(path)
    for object_path in _object_paths(factory()):
        candidate = copy.deepcopy(factory())
        node: Any = candidate
        for part in object_path:
            node = node[part]
        node["ats_unexpected_member"] = True
        _reject(validator, candidate)


@pytest.mark.parametrize("bad", [True, False, 1.5, "1"])
def test_integer_fields_reject_bool_float_and_text(bad: Any) -> None:
    _reject(_validator(REQUEST_SCHEMA_PATH), _set(_request(), ("scenario", "maximum_controller_ticks"), bad))
    _reject(_validator(RESULT_SCHEMA_PATH), _set(_result(), ("run", "controller_tick_count"), bad))


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_numbers_are_rejected(bad: float) -> None:
    _reject(_validator(REQUEST_SCHEMA_PATH), _set(_request(), ("scenario", "commands", 0, "joint_positions", 0), bad))
    _reject(_validator(RESULT_SCHEMA_PATH), _set(_result(), ("evidence", "control_telemetry", 0, "target_positions", 0), bad))


def test_configuration_order_is_structural_and_positive() -> None:
    validator = _validator(REQUEST_SCHEMA_PATH)
    for member in ("sender_interval_margin_ns", "fault_timeout_margin_ns"):
        _reject(validator, _set(_request(), ("scenario", "interpolator", "configuration", member), 0))
    config = _request()["scenario"]["interpolator"]["configuration"]
    maximum_sender = config["minimum_message_interval_ns"] + config["sender_interval_margin_ns"]
    fault_timeout = config["hold_timeout_ns"] + config["fault_timeout_margin_ns"]
    assert maximum_sender > config["minimum_message_interval_ns"]
    assert fault_timeout > config["hold_timeout_ns"]


def test_joint_minimum_may_not_exceed_maximum_semantically() -> None:
    candidate = _set(_request(), ("scenario", "interpolator", "joint_limits", 0, "position", "minimum"), 3.0)
    _accept(_validator(REQUEST_SCHEMA_PATH), candidate)
    assert _request_semantic_errors(candidate) == ("joint_limit_order:0:position",)


def test_controller_range_and_cumulative_delivery_are_bounded() -> None:
    reversed_range = _set(_request(), ("scenario", "controller_start", "ns"), 2_000_000_000)
    assert "controller_range_invalid" in _request_semantic_errors(reversed_range)
    validator = _validator(REQUEST_SCHEMA_PATH)
    _reject(validator, _set(_request(), ("scenario", "commands", 0, "delivery", "offset_ns"), MAX_OFFSET_NS + 1))
    max_commands = copy.deepcopy(_request())
    template = max_commands["scenario"]["commands"][0]
    template["delivery"]["offset_ns"] = MAX_OFFSET_NS
    max_commands["scenario"]["commands"] = [copy.deepcopy(template) for _ in range(MAX_COMMANDS)]
    _accept(validator, max_commands)
    assert sum(item["delivery"]["offset_ns"] for item in max_commands["scenario"]["commands"]) == MAX_CUMULATIVE_NS
    assert "delivery_sum_overflow" not in _request_semantic_errors(max_commands)


def test_telemetry_completeness_has_no_claimed_retained_counts() -> None:
    document = json.dumps(_load(RESULT_SCHEMA_PATH)) + json.dumps(_result())
    assert "retained_count" not in document
    assert "input_ceiling" not in document
    assert "control_ceiling" not in document


@pytest.mark.parametrize("section,count_field", [("input_telemetry", "delivered_command_count"), ("control_telemetry", "controller_tick_count")])
def test_complete_evidence_requires_exact_contiguous_samples(section: str, count_field: str) -> None:
    validator = _validator(RESULT_SCHEMA_PATH)
    missing = _result()
    missing["evidence"][section].pop()
    _accept(validator, missing)
    assert any(
        "count_mismatch" in error
        for error in _result_semantic_errors(missing, _request())
    )

    gap = _result()
    gap["evidence"][section][0]["sequence"] = 1
    _accept(validator, gap)
    assert any(
        "sequence_gap" in error
        for error in _result_semantic_errors(gap, _request())
    )

    assert len(_result()["evidence"][section]) == _result()["run"][count_field]


@pytest.mark.parametrize(
    "outcome",
    [
        "invalid_controller_range",
        "invalid_controller_period",
        "delivery_times_out_of_order",
        "controller_tick_limit_exceeded",
    ],
)
def test_early_return_has_truthful_complete_zero_telemetry(outcome: str) -> None:
    candidate = _result()
    candidate["run"].update(
        outcome=outcome,
        final_state="buffering",
        fault_reason="none",
        shutdown_phase="running",
        delivered_command_count=0,
        controller_tick_count=0,
    )
    candidate["evidence"]["input_telemetry"] = []
    candidate["evidence"]["control_telemetry"] = []
    _accept(_validator(RESULT_SCHEMA_PATH), candidate)
    assert _result_semantic_errors(candidate, _request()) == ()
    assert _oracle_evidence_class(candidate, _request()) == "mechanically_evaluable"


@pytest.mark.parametrize("outcome", ["completed", "faulted"])
def test_executed_runs_cannot_omit_telemetry(outcome: str) -> None:
    candidate = _result()
    candidate["run"]["outcome"] = outcome
    if outcome == "faulted":
        candidate["run"].update(final_state="faulted", fault_reason="receive_timeout")
    candidate["run"].update(delivered_command_count=0, controller_tick_count=0)
    candidate["evidence"]["input_telemetry"] = []
    candidate["evidence"]["control_telemetry"] = []
    _reject(_validator(RESULT_SCHEMA_PATH), candidate)


@pytest.mark.parametrize("field", ["input_complete", "control_complete"])
def test_complete_evidence_rejects_capture_loss(field: str) -> None:
    _reject(_validator(RESULT_SCHEMA_PATH), _set(_result(), ("evidence", "capture", field), False))


@pytest.mark.parametrize("field", ["dropped_input_telemetry_count", "dropped_control_telemetry_count"])
def test_complete_evidence_rejects_dropped_telemetry(field: str) -> None:
    _reject(_validator(RESULT_SCHEMA_PATH), _set(_result(), ("run", field), 1))


def test_incomplete_evidence_is_never_oracle_pass() -> None:
    candidate = _result()
    candidate["evidence_completeness"] = "incomplete"
    candidate["evidence"]["capture"]["input_complete"] = False
    _accept(_validator(RESULT_SCHEMA_PATH), candidate)
    assert _result_semantic_errors(candidate, _request()) == ()
    assert _oracle_evidence_class(candidate, _request()) == "insufficient_evidence"


def test_incomplete_evidence_requires_a_real_loss_reason() -> None:
    candidate = _set(_result(), ("evidence_completeness",), "incomplete")
    _accept(_validator(RESULT_SCHEMA_PATH), candidate)
    assert _result_semantic_errors(candidate, _request()) == ("incomplete_without_loss",)


def test_fully_observed_fault_is_complete_but_not_a_completed_harness_outcome() -> None:
    candidate = _result()
    candidate["run"].update(outcome="faulted", final_state="faulted", fault_reason="receive_timeout")
    candidate["evidence"]["control_telemetry"][-1].update(
        result="faulted", state="faulted", fault_reason="receive_timeout", has_target=False
    )
    _accept(_validator(RESULT_SCHEMA_PATH), candidate)
    assert candidate["evidence_completeness"] == "complete"
    assert _result_semantic_errors(candidate, _request()) == ()


def test_completed_run_cannot_end_with_faulted_control() -> None:
    candidate = _result()
    candidate["evidence"]["control_telemetry"][-1].update(
        result="faulted",
        state="faulted",
        fault_reason="receive_timeout",
        has_target=False,
    )
    _accept(_validator(RESULT_SCHEMA_PATH), candidate)
    errors = _result_semantic_errors(candidate, _request())
    assert "completed_terminal_fault" in errors
    assert "terminal_state_mismatch" in errors
    assert "terminal_fault_mismatch" in errors
    _reject(
        _validator(RESULT_SCHEMA_PATH),
        _set(_result(), ("run", "final_state"), "faulted"),
    )


def test_faulted_run_must_match_final_control_state_and_reason() -> None:
    candidate = _result()
    candidate["run"].update(
        outcome="faulted",
        final_state="faulted",
        fault_reason="receive_timeout",
    )
    candidate["evidence"]["control_telemetry"][-1].update(
        result="faulted",
        state="faulted",
        fault_reason="excessive_sender_gap",
        has_target=False,
    )
    _accept(_validator(RESULT_SCHEMA_PATH), candidate)
    assert "terminal_fault_mismatch" in _result_semantic_errors(candidate, _request())


@pytest.mark.parametrize("reason", TRAJECTORY_REASONS)
def test_trajectory_failures_require_time_and_value(reason: str) -> None:
    validator = _validator(RESULT_SCHEMA_PATH)
    sample = _result()["evidence"]["control_telemetry"][-1]
    sample.update(
        result="faulted",
        state="faulted",
        fault_reason=reason,
        has_target=False,
        trajectory_failure_time_seconds=0.125,
        trajectory_failure_value=-2.5,
    )
    candidate = _set(_result(), ("evidence", "control_telemetry", 2), sample)
    candidate["run"].update(outcome="faulted", final_state="faulted", fault_reason=reason)
    _accept(validator, candidate)
    assert _result_semantic_errors(candidate, _request()) == ()
    _reject(validator, _set(candidate, ("evidence", "control_telemetry", 2, "trajectory_failure_time_seconds"), None))
    _reject(validator, _set(candidate, ("evidence", "control_telemetry", 2, "trajectory_failure_value"), None))


def test_non_trajectory_samples_require_null_trajectory_details() -> None:
    _reject(_validator(RESULT_SCHEMA_PATH), _set(_result(), ("evidence", "control_telemetry", 0, "trajectory_failure_value"), 1.0))


def test_trajectory_sample_and_terminal_run_must_reconcile() -> None:
    candidate = _result()
    candidate["evidence"]["control_telemetry"][-1].update(
        result="faulted",
        state="faulted",
        fault_reason="trajectory_jerk_limit_exceeded",
        has_target=False,
        trajectory_failure_time_seconds=0.5,
        trajectory_failure_value=42.0,
    )
    _accept(_validator(RESULT_SCHEMA_PATH), candidate)
    errors = _result_semantic_errors(candidate, _request())
    assert "completed_terminal_fault" in errors
    assert "terminal_state_mismatch" in errors
    assert "terminal_fault_mismatch" in errors

    missing = _result()
    missing["run"].update(
        outcome="faulted",
        final_state="faulted",
        fault_reason="trajectory_jerk_limit_exceeded",
    )
    errors = _result_semantic_errors(missing, _request())
    assert "terminal_state_mismatch" in errors
    assert "terminal_fault_mismatch" in errors
    assert "faulted_terminal_not_faulted" in errors


@pytest.mark.parametrize(
    "termination,exit_code",
    [("nonzero_exit", 1), ("timeout_kill", None), ("cancel_kill", None), ("adapter_failure", None)],
)
def test_parseable_harness_output_cannot_override_bad_process_facts(
    termination: str, exit_code: int | None
) -> None:
    candidate = _result()
    candidate["process"]["termination"] = termination
    candidate["process"]["exit_code"] = exit_code
    if termination != "nonzero_exit":
        candidate["process_disposition"] = "adapter_failure"
        candidate["evidence_completeness"] = "incomplete"
        candidate["evidence"]["capture"]["input_complete"] = False
        del candidate["run"]
    if "run" in candidate:
        assert "process_harness_contradiction" in _result_semantic_errors(
            candidate, _request()
        )
    else:
        _reject(_validator(RESULT_SCHEMA_PATH), candidate)


def test_nonzero_exit_with_parseable_success_is_schema_and_semantic_failure() -> None:
    candidate = _result()
    candidate["process"].update(termination="nonzero_exit", exit_code=7)
    _reject(_validator(RESULT_SCHEMA_PATH), candidate)
    assert "process_harness_contradiction" in _result_semantic_errors(
        candidate, _request()
    )


@pytest.mark.parametrize(
    "disposition,termination",
    [
        ("timed_out", "timeout_kill"),
        ("cancelled", "cancel_kill"),
        ("output_limit_exceeded", "output_kill"),
        ("adapter_failure", "adapter_failure"),
    ],
)
def test_aborted_dispositions_have_exact_termination_facts(
    disposition: str, termination: str
) -> None:
    candidate = _result()
    candidate["process_disposition"] = disposition
    candidate["process"]["termination"] = termination
    candidate["process"]["exit_code"] = None
    candidate["process"]["stdout"]["parsed"] = False
    candidate["evidence_completeness"] = "incomplete"
    candidate["evidence"]["capture"]["input_complete"] = False
    del candidate["run"]
    validator = _validator(RESULT_SCHEMA_PATH)
    _accept(validator, candidate)
    candidate["process"]["termination"] = "adapter_failure" if termination != "adapter_failure" else "timeout_kill"
    _reject(validator, candidate)


def test_request_rejected_envelope_invents_no_identity() -> None:
    candidate = {
        "contract_version": "1.0",
        "process_disposition": "request_rejected",
        "identity_status": "unavailable",
        "process": {
            "started": False,
            "termination": "not_started",
            "exit_code": None,
            "stdout": {"digest": EMPTY_DIGEST, "byte_count": 0, "complete": True, "parsed": False},
            "stderr": {
                "redaction_profile": "ats-host-secrets-v1",
                "redacted_digest": EMPTY_DIGEST,
                "redacted_byte_count": 0,
                "source_truncated": False,
                "retention_truncated": False,
            },
            "isolation": {
                "policy": "appcontainer-zero-capabilities-job-v1",
                "network_policy": "appcontainer-zero-capabilities-v1",
                "status": "not_attempted",
                "appcontainer_sid_digest": None,
                "capability_count": 0,
                "job_kill_on_close": False,
                "active_process_limit": 1,
                "breakaway_denied": False,
                "child_assigned_before_resume": False,
            },
        },
        "evidence_completeness": "unavailable",
        "diagnostics": {"codes": ["request_invalid"], "truncated": False},
    }
    _accept(_validator(RESULT_SCHEMA_PATH), candidate)
    for field in ("identity", "run", "evidence"):
        _reject(_validator(RESULT_SCHEMA_PATH), {**candidate, field: {}})
    _reject(
        _validator(RESULT_SCHEMA_PATH),
        _set(candidate, ("process", "stdout", "byte_count"), 1),
    )


@pytest.mark.parametrize("identity_status", ["unavailable", "request_bound"])
def test_launch_failure_may_truthfully_have_or_lack_bound_identity(identity_status: str) -> None:
    candidate = {
        "contract_version": "1.0",
        "process_disposition": "launch_failed",
        "identity_status": identity_status,
        "process": {
            "started": False,
            "termination": "launch_failed",
            "exit_code": None,
            "stdout": {"digest": EMPTY_DIGEST, "byte_count": 0, "complete": True, "parsed": False},
            "stderr": {
                "redaction_profile": "ats-host-secrets-v1",
                "redacted_digest": EMPTY_DIGEST,
                "redacted_byte_count": 0,
                "source_truncated": False,
                "retention_truncated": False,
            },
            "isolation": {
                "policy": "appcontainer-zero-capabilities-job-v1",
                "network_policy": "appcontainer-zero-capabilities-v1",
                "status": "failed",
                "appcontainer_sid_digest": None,
                "capability_count": 0,
                "job_kill_on_close": False,
                "active_process_limit": 1,
                "breakaway_denied": False,
                "child_assigned_before_resume": False,
            },
        },
        "evidence_completeness": "unavailable",
        "diagnostics": {"codes": ["launch_failed"], "truncated": False},
    }
    if identity_status == "request_bound":
        candidate["identity"] = copy.deepcopy(_result()["identity"])
    _accept(_validator(RESULT_SCHEMA_PATH), candidate)


def test_stderr_record_is_redacted_before_digest_and_contains_no_raw_text() -> None:
    stderr = _result()["process"]["stderr"]
    assert set(stderr) == {
        "redaction_profile",
        "redacted_digest",
        "redacted_byte_count",
        "source_truncated",
        "retention_truncated",
    }
    assert stderr["redaction_profile"] == "ats-host-secrets-v1"
    for forbidden in ("raw", "text", "path", "environment", "credential"):
        assert forbidden not in json.dumps(stderr).lower()
    _reject(_validator(RESULT_SCHEMA_PATH), _set(_result(), ("process", "stderr", "raw_text"), "secret"))


def test_profile_freezes_process_isolation_policy() -> None:
    process = _load(PROFILE_PATH)["process"]
    assert process["child_environment_allowlist"] == ["SYSTEMROOT", "WINDIR"]
    assert process["working_directory_policy"] == "empty_sandbox_directory"
    assert process["inherited_handles"] is False
    assert (
        process["process_group_policy"]
        == "windows-job-kill-on-close-active-process-1-no-breakaway-v1"
    )
    assert process["windows_isolation_policy"] == "appcontainer-zero-capabilities-job-v1"
    assert process["windows_network_deny_policy"] == "appcontainer-zero-capabilities-v1"
    assert process["network_access"] is False
    assert process["stderr_retention"] == "redact_then_hash"
    assert process["stderr_redaction_profile"] == "ats-host-secrets-v1"
    assert _request()["process"] == {key: process[key] for key in _request()["process"]}


def test_child_environment_allowlist_is_exactly_two_pinned_entries() -> None:
    validator = _validator(REQUEST_SCHEMA_PATH)
    path = ("process", "child_environment_allowlist")
    for invalid in (
        [],
        ["SYSTEMROOT"],
        ["WINDIR", "SYSTEMROOT"],
        ["SYSTEMROOT", "WINDIR", "PATH"],
        ["SYSTEMROOT", "WINDIR", "SYSTEMROOT"],
    ):
        _reject(validator, _set(_request(), path, invalid))
    assert _request()["process"]["child_environment_allowlist"] == ["SYSTEMROOT", "WINDIR"]


def test_established_windows_isolation_attestation_is_fail_closed() -> None:
    validator = _validator(RESULT_SCHEMA_PATH)
    isolation = _result()["process"]["isolation"]
    assert isolation == {
        "policy": "appcontainer-zero-capabilities-job-v1",
        "network_policy": "appcontainer-zero-capabilities-v1",
        "status": "established",
        "appcontainer_sid_digest": EMPTY_DIGEST,
        "capability_count": 0,
        "job_kill_on_close": True,
        "active_process_limit": 1,
        "breakaway_denied": True,
        "child_assigned_before_resume": True,
    }
    for field, value in (
        ("capability_count", 1),
        ("job_kill_on_close", False),
        ("active_process_limit", 2),
        ("breakaway_denied", False),
        ("child_assigned_before_resume", False),
        ("appcontainer_sid_digest", None),
    ):
        _reject(validator, _set(_result(), ("process", "isolation", field), value))


def test_stderr_algorithm_is_byte_exact_and_boundary_complete() -> None:
    text = CONTRACT_PATH.read_text(encoding="utf-8")
    for required in (
        "[SOURCE_LIMIT_EXCEEDED]\\n",
        "[INVALID_UTF8]\\n",
        "[ENV]",
        "[SECRET]",
        "[PATH]",
        "[CONTROL]",
        "\\n[REDACTED_TRUNCATED]\\n",
        "16362",
        "16384",
        "16385",
        "leftmost-longest",
        "strict UTF-8",
        "redacted_digest",
        "redacted_byte_count",
        "retention_truncated",
    ):
        assert required in text


def test_windows_containment_contract_names_implementable_attestation_steps() -> None:
    text = CONTRACT_PATH.read_text(encoding="utf-8")
    for required in (
        "CreateAppContainerProfile",
        "PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES",
        "CapabilityCount=0",
        "NetworkIsolationGetAppContainerConfig",
        "CreateProcessW",
        "CREATE_SUSPENDED",
        "PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
        "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
        "JOB_OBJECT_LIMIT_ACTIVE_PROCESS",
        "IsProcessInJob",
        "QueryInformationJobObject",
        "ResumeThread",
    ):
        assert required in text


def test_docs_freeze_all_eight_repair_requirements() -> None:
    text = CONTRACT_PATH.read_text(encoding="utf-8")
    build = BUILD_PATH.read_text(encoding="utf-8")
    required = (
        "evidence completeness",
        "process disposition",
        "harness outcome",
        PINNED_COMMIT,
        PROFILE_DIGEST,
        "trajectory_failure_time_seconds",
        "trajectory_failure_value",
        "redact",
        "child environment",
        "working directory",
        "process group",
        "network",
        "semantic predicate",
    )
    for phrase in required:
        assert phrase.lower() in text.lower()
    assert "redact" in build.lower()
    assert "network" in build.lower()


def test_no_contract_file_introduces_execution_or_external_authority() -> None:
    profile = _load(PROFILE_PATH)
    assert profile["process"]["shell"] is False
    assert profile["process"]["ambient_retry"] is False
    assert profile["process"]["inherited_environment"] is False
    assert profile["process"]["inherited_credentials"] is False
    assert profile["process"]["network_access"] is False
    assert profile["executable"]["executable_digest"] is None
    assert profile["executable"]["digest_status"] == "pending_build_record"


# ---------------------------------------------------------------------------
# Revision 3: the locally corrected inclusive-minimum candidate is a second,
# separately named contract. The published v1.0.0 pair above is frozen and is
# never re-derived, renamed, or relaxed by anything below.
# ---------------------------------------------------------------------------

CANDIDATE_REQUEST_SCHEMA_PATH = (
    ROOT / "schemas" / "tci" / "virtual-time-request-v1.0.1-candidate.schema.json"
)
CANDIDATE_RESULT_SCHEMA_PATH = (
    ROOT / "schemas" / "tci" / "virtual-time-result-v1.0.1-candidate.schema.json"
)
CANDIDATE_PROFILE_PATH = ROOT / "config" / "tci" / "v1.0.1-candidate.json"
CANDIDATE_REQUEST_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "tci" / "valid-request-v1.0.1-candidate.json"
)
CANDIDATE_RESULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "tci" / "valid-result-v1.0.1-candidate.json"
)

CANDIDATE_COMMIT = "f1b804f43ee8ba5d0a1b9cee15ec3fa6e6b444d1"
CANDIDATE_BUILD = "tci-1.0.1-candidate-msvc19.50-x64-release-observed"
CANDIDATE_TARGET_ID = "tci-virtual-time-v1.0.1-candidate"
CANDIDATE_PROFILE_DIGEST = "2cd390ef2564586aeceb88221333a79bcc138053738e236e7c946eec989b7e7b"


def _candidate_request() -> dict[str, Any]:
    return _load(CANDIDATE_REQUEST_FIXTURE_PATH)


def _candidate_result() -> dict[str, Any]:
    return _load(CANDIDATE_RESULT_FIXTURE_PATH)


@pytest.mark.parametrize(
    "path", [CANDIDATE_REQUEST_SCHEMA_PATH, CANDIDATE_RESULT_SCHEMA_PATH]
)
def test_candidate_schemas_are_valid_self_contained_draft_2020_12(path: Path) -> None:
    schema = _load(path)
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert _references_are_local(schema)
    assert "v1.0.1-candidate" in schema["$id"]


def test_candidate_schemas_are_separately_named_from_the_published_pair() -> None:
    published_ids = {
        _load(REQUEST_SCHEMA_PATH)["$id"],
        _load(RESULT_SCHEMA_PATH)["$id"],
    }
    candidate_ids = {
        _load(CANDIDATE_REQUEST_SCHEMA_PATH)["$id"],
        _load(CANDIDATE_RESULT_SCHEMA_PATH)["$id"],
    }
    assert published_ids.isdisjoint(candidate_ids)
    assert len(candidate_ids) == 2


#: The only members a candidate schema may differ in: its own identity pins and its own prose.
#: Every bound, enum, required list, and ``additionalProperties`` is asserted identical here.
DOCUMENTATION_MEMBERS = frozenset({"$id", "title", "description"})
PUBLISHED_IDENTITY_VALUES = frozenset(
    {"tci-virtual-time-v1.0.0", PROFILE_DIGEST, PINNED_COMMIT, PINNED_BUILD, "v1.0.0"}
)
CANDIDATE_IDENTITY_VALUES = frozenset(
    {
        CANDIDATE_TARGET_ID,
        CANDIDATE_PROFILE_DIGEST,
        CANDIDATE_COMMIT,
        CANDIDATE_BUILD,
        "1.0.1-candidate",
    }
)
REQUEST_IDENTITY_MEMBERS = frozenset(
    {
        "properties/target_id/const",
        "properties/profile_digest/const",
        "$defs/target/properties/release/const",
        "$defs/target/properties/commit/const",
        "$defs/build/properties/build_id/const",
    }
)
RESULT_IDENTITY_MEMBERS = frozenset(
    {
        "$defs/identity/properties/target_id/const",
        "$defs/identity/properties/profile_digest/const",
        "$defs/identity/properties/target_commit/const",
        "$defs/identity/properties/build_id/const",
    }
)


def _leaves(value: Any, path: tuple[str | int, ...] = ()) -> dict[str, Any]:
    if isinstance(value, dict):
        return {
            member: leaf
            for key, child in value.items()
            for member, leaf in _leaves(child, (*path, key)).items()
        }
    if isinstance(value, list):
        return {
            member: leaf
            for index, child in enumerate(value)
            for member, leaf in _leaves(child, (*path, index)).items()
        }
    return {"/".join(str(part) for part in path): value}


@pytest.mark.parametrize(
    "published_path,candidate_path,identity_members",
    [
        (REQUEST_SCHEMA_PATH, CANDIDATE_REQUEST_SCHEMA_PATH, REQUEST_IDENTITY_MEMBERS),
        (RESULT_SCHEMA_PATH, CANDIDATE_RESULT_SCHEMA_PATH, RESULT_IDENTITY_MEMBERS),
    ],
)
def test_candidate_schemas_differ_only_in_pinned_identity_and_documentation(
    published_path: Path, candidate_path: Path, identity_members: frozenset[str]
) -> None:
    """The candidate is the published contract with a new identity, not a relaxed contract."""
    published = _leaves(_load(published_path))
    candidate = _leaves(_load(candidate_path))
    assert set(published) == set(candidate)
    changed = {path for path, value in published.items() if candidate[path] != value}
    assert frozenset(changed) == identity_members | DOCUMENTATION_MEMBERS
    pinned = {path: candidate[path] for path in sorted(identity_members)}
    assert set(pinned.values()) & set(PUBLISHED_IDENTITY_VALUES) == set()
    assert set(pinned.values()) & set(CANDIDATE_IDENTITY_VALUES) == set(pinned.values())


def test_candidate_fixtures_pass_candidate_schema_and_semantic_validation() -> None:
    request, result = _candidate_request(), _candidate_result()
    _accept(_validator(CANDIDATE_REQUEST_SCHEMA_PATH), request)
    _accept(_validator(CANDIDATE_RESULT_SCHEMA_PATH), result)
    assert _request_semantic_errors(request) == ()
    assert _result_semantic_errors(result, request) == ()


def test_candidate_profile_digest_is_exact_canonical_identity() -> None:
    assert canonical_digest(_load(CANDIDATE_PROFILE_PATH)) == CANDIDATE_PROFILE_DIGEST
    assert _candidate_request()["profile_digest"] == CANDIDATE_PROFILE_DIGEST
    assert CANDIDATE_PROFILE_DIGEST != PROFILE_DIGEST


def test_candidate_result_binds_exact_request_identity() -> None:
    request, result = _candidate_request(), _candidate_result()
    identity = result["identity"]
    assert identity["request_digest"] == canonical_digest(request)
    assert identity["request_id"] == request["request_id"]
    assert identity["target_id"] == CANDIDATE_TARGET_ID
    assert identity["profile_digest"] == CANDIDATE_PROFILE_DIGEST
    assert identity["target_commit"] == CANDIDATE_COMMIT
    assert identity["build_id"] == CANDIDATE_BUILD
    assert identity["executable_digest"] == request["executable"]["executable_digest"]
    assert _result_semantic_errors(result, request) == ()


def test_candidate_request_rejects_the_published_identity_and_vice_versa() -> None:
    """Mixed lineage is a schema failure in both directions, not a merge of the two."""
    published, candidate = _request(), _candidate_request()
    assert published["target_id"] != candidate["target_id"]
    _reject(_validator(CANDIDATE_REQUEST_SCHEMA_PATH), published)
    _reject(_validator(REQUEST_SCHEMA_PATH), candidate)
    published_result, candidate_result = _result(), _candidate_result()
    _reject(_validator(CANDIDATE_RESULT_SCHEMA_PATH), published_result)
    _reject(_validator(RESULT_SCHEMA_PATH), candidate_result)


@pytest.mark.parametrize(
    "path,replacement",
    [
        (("profile_digest",), EMPTY_DIGEST),
        (("target", "commit"), "0" * 40),
        (("target", "release"), "v1.0.0"),
        (("build", "build_id"), PINNED_BUILD),
        (("build", "compiler_id"), "other-compiler"),
        (("target_id",), "tci-virtual-time-v1.0.0"),
    ],
)
def test_candidate_request_rejects_pinned_identity_substitution(
    path: tuple[str, ...], replacement: Any
) -> None:
    _reject(
        _validator(CANDIDATE_REQUEST_SCHEMA_PATH),
        _set(_candidate_request(), path, replacement),
    )


@pytest.mark.parametrize(
    "path,replacement",
    [
        (("identity", "profile_digest"), PROFILE_DIGEST),
        (("identity", "target_commit"), PINNED_COMMIT),
        (("identity", "build_id"), PINNED_BUILD),
        (("identity", "target_id"), "tci-virtual-time-v1.0.0"),
    ],
)
def test_candidate_result_rejects_pinned_identity_substitution(
    path: tuple[str, ...], replacement: Any
) -> None:
    _reject(
        _validator(CANDIDATE_RESULT_SCHEMA_PATH),
        _set(_candidate_result(), path, replacement),
    )


@pytest.mark.parametrize(
    "path,factory",
    [
        (CANDIDATE_REQUEST_SCHEMA_PATH, _candidate_request),
        (CANDIDATE_RESULT_SCHEMA_PATH, _candidate_result),
    ],
)
def test_every_candidate_object_rejects_unknown_members(path: Path, factory: Any) -> None:
    validator = _validator(path)
    for object_path in _object_paths(factory()):
        with_extra = _set(factory(), (*object_path, "__unknown__"), 1)
        _reject(validator, with_extra)


def test_candidate_result_rejects_cross_document_mismatch() -> None:
    request, result = _candidate_request(), _candidate_result()
    result["identity"]["request_digest"] = "1" * 64
    _accept(_validator(CANDIDATE_RESULT_SCHEMA_PATH), result)
    assert _result_semantic_errors(result, request) == (
        "request_binding_mismatch:request_digest",
    )
    assert _oracle_evidence_class(result, request) == "invalid"


def test_candidate_profile_freezes_the_same_isolation_policy() -> None:
    candidate, published = _load(CANDIDATE_PROFILE_PATH), _load(PROFILE_PATH)
    assert candidate["process"] == published["process"]
    assert candidate["telemetry"] == published["telemetry"]
    assert candidate["scenario_limits"] == published["scenario_limits"]
    assert candidate["executable"]["digest_status"] == "pending_build_record"
    assert candidate["executable"]["executable_digest"] is None
    assert candidate["schema_version"] == published["schema_version"]
    assert candidate["contract_version"] == published["contract_version"]
    assert candidate["profile_id"] == CANDIDATE_TARGET_ID


def test_candidate_profile_documents_the_inclusive_minimum_correction() -> None:
    candidate = _load(CANDIDATE_PROFILE_PATH)
    note = candidate["build"]["evidence_note"]
    assert CANDIDATE_COMMIT in note
    assert "inclusive" in note or "strict-less-than" in note
    assert candidate["target"]["release"] == "1.0.1-candidate"
    assert candidate["target"]["commit"] == CANDIDATE_COMMIT
    assert candidate["build"]["build_id"] == CANDIDATE_BUILD


def test_candidate_fixtures_exercise_the_inclusive_minimum_boundary() -> None:
    """The corrected comparison is about the sender interval exactly at the minimum.

    The published v1.0.0 boundary fixture and the candidate boundary fixture send every message
    one minimum interval apart and both terminate cleanly, so the equal-interval case is the
    behavior that differs between the two targets. The candidate fixture must therefore keep the
    exact-minimum spacing, and the corrected target must accept it.
    """
    request = _candidate_request()
    config = request["scenario"]["interpolator"]["configuration"]
    minimum = config["minimum_message_interval_ns"]
    sender_times = [command["sender_time"]["ns"] for command in request["scenario"]["commands"]]
    assert minimum > 0
    assert len(sender_times) >= 2
    assert [b - a for a, b in itertools.pairwise(sender_times)] == [minimum] * (
        len(sender_times) - 1
    )
    assert _request_semantic_errors(request) == ()
    assert _candidate_result()["run"]["outcome"] == "completed"
    assert _candidate_result()["run"]["fault_reason"] == "none"
    retained = _candidate_result()
    assert retained["process_disposition"] == "exited"
    assert retained["evidence_completeness"] == "complete"
    assert [
        sample["result"] for sample in retained["evidence"]["input_telemetry"]
    ] == ["accepted"] * len(sender_times)


def test_published_v1_0_0_lineage_is_unchanged_by_the_candidate() -> None:
    """Adding the candidate must not alter the published pair, its profile, or its fixtures."""
    assert canonical_digest(_load(PROFILE_PATH)) == PROFILE_DIGEST
    published_request = _load(REQUEST_SCHEMA_PATH)
    published_result = _load(RESULT_SCHEMA_PATH)
    assert published_request["properties"]["target_id"]["const"] == "tci-virtual-time-v1.0.0"
    assert published_result["$defs"]["identity"]["properties"]["target_id"]["const"] == (
        "tci-virtual-time-v1.0.0"
    )
    request, result = _request(), _result()
    _accept(_validator(REQUEST_SCHEMA_PATH), request)
    _accept(_validator(RESULT_SCHEMA_PATH), result)
    assert _request_semantic_errors(request) == ()
    assert _result_semantic_errors(result, request) == ()
    assert request["target"]["commit"] == PINNED_COMMIT
    assert request["build"]["build_id"] == PINNED_BUILD
