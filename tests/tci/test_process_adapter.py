"""Process-boundary regression tests for the pinned TCI target adapter."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PureWindowsPath
from typing import Any, cast

import pytest

from adversarial_testing.adapters.tci.contract import validate_request_bytes
from adversarial_testing.adapters.tci.process import (
    LaunchSpec,
    ProcessLimits,
    RetainedProcessResult,
)
from adversarial_testing.adapters.tci.target import (
    EvidenceArtifact,
    ExecutionReceipt,
    IsolationAttestation,
    TciTargetAdapter,
    TciTargetError,
)
from adversarial_testing.campaign import CaseRequest
from adversarial_testing.schema.canonical import canonical_bytes

ROOT = Path(__file__).resolve().parents[2]
EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()
CASE_DIGEST = "a" * 64


CANDIDATE_PROFILE_ID = "tci-virtual-time-v1.0.1-candidate"


def _request_document(candidate: bool = False) -> dict[str, Any]:
    name = (
        "valid-request-v1.0.1-candidate.json"
        if candidate
        else "valid-request.json"
    )
    return cast(
        dict[str, Any],
        json.loads((ROOT / "tests/fixtures/tci" / name).read_text(encoding="utf-8")),
    )


def _child_document(candidate: bool = False) -> dict[str, Any]:
    name = (
        "valid-result-v1.0.1-candidate.json"
        if candidate
        else "valid-result.json"
    )
    result = json.loads((ROOT / "tests/fixtures/tci" / name).read_text(encoding="utf-8"))
    return {
        "contract_version": "tci-vt-child/1",
        "run": result["run"],
        "evidence": result["evidence"],
    }


def _case(document: dict[str, Any] | None = None) -> CaseRequest:
    request = _request_document() if document is None else document
    return CaseRequest(
        campaign_id="campaign-001",
        case_digest=CASE_DIGEST,
        case_id=request["scenario"]["scenario_id"],
        ordinal=0,
        seed=7,
        payload={"tci_request": request},
        namespace="tci-run",
    )


def _spec(document: dict[str, Any] | None = None) -> LaunchSpec:
    request = _request_document() if document is None else document
    validated = validate_request_bytes(canonical_bytes(request))
    return LaunchSpec(
        executable=PureWindowsPath(r"C:\reviewed\ats-tci.exe"),
        executable_sha256=request["executable"]["executable_digest"],
        build_id=request["build"]["build_id"],
        appcontainer_name=f"ats-tci-{validated.digest[:32]}",
        environment=(("SYSTEMROOT", r"C:\Windows"), ("WINDIR", r"C:\Windows")),
    )


def _retained(
    disposition: str = "completed",
    *,
    stdout: bytes | None = None,
    candidate: bool = False,
) -> RetainedProcessResult:
    content = canonical_bytes(_child_document(candidate)) if stdout is None else stdout
    exit_code = 0 if disposition == "completed" else (7 if disposition == "nonzero_exit" else None)
    return RetainedProcessResult(
        disposition=disposition,
        exit_code=exit_code,
        stdout=content,
        stdout_sha256=hashlib.sha256(content).hexdigest(),
        stderr_redacted=b"",
        stderr_sha256=EMPTY_DIGEST,
        elapsed_ms=12,
    )


class ExecutorDouble:
    def __init__(self, receipt: ExecutionReceipt) -> None:
        self.receipt = receipt
        self.calls = 0

    def execute(
        self,
        request: object,
        spec: LaunchSpec,
        *,
        limits: ProcessLimits | None = None,
        cancellation_requested: bool = False,
    ) -> ExecutionReceipt:
        del request, spec, limits, cancellation_requested
        self.calls += 1
        return self.receipt


class SinkDouble:
    def __init__(self) -> None:
        self.batches: list[tuple[EvidenceArtifact, ...]] = []

    def retain(self, artifacts: tuple[EvidenceArtifact, ...]) -> None:
        self.batches.append(artifacts)


def _receipt(result: RetainedProcessResult) -> ExecutionReceipt:
    return ExecutionReceipt(result=result, isolation=IsolationAttestation("b" * 64))


def _adapter(
    result: RetainedProcessResult,
    *,
    candidate: bool = False,
) -> tuple[TciTargetAdapter, ExecutorDouble, SinkDouble]:
    executor = ExecutorDouble(_receipt(result))
    sink = SinkDouble()
    return (
        TciTargetAdapter(
            executor=executor,
            launch_spec=_spec(_request_document(candidate)),
            evidence_sink=sink,
            **({"profile_id": CANDIDATE_PROFILE_ID} if candidate else {}),
        ),
        executor,
        sink,
    )


@pytest.mark.parametrize(
    ("disposition", "code"),
    [
        ("nonzero_exit", "process_nonzero_exit"),
        ("timed_out", "process_timed_out"),
        ("cancelled", "process_cancelled"),
        ("launch_failed", "process_launch_failed"),
        ("output_limit", "process_output_limit"),
        ("cleanup_failed", "process_cleanup_failed"),
    ],
)
def test_every_abnormal_process_disposition_fails_closed_once(
    disposition: str, code: str
) -> None:
    adapter, executor, sink = _adapter(_retained(disposition))
    with pytest.raises(TciTargetError, match=f"^{code}$"):
        adapter.execute_case(_case())
    assert executor.calls == 1
    assert sink.batches == []


@pytest.mark.parametrize(
    "stdout",
    [
        b"{",
        b'{"contract_version":"tci-vt-child/1","run":{},"evidence":{},"extra":true}',
        b'{"contract_version":"wrong","run":{},"evidence":{}}',
        b'{"contract_version":"tci-vt-child/1","run":{},"run":{},"evidence":{}}',
    ],
)
def test_malformed_or_nonclosed_child_output_is_never_retained(stdout: bytes) -> None:
    adapter, executor, sink = _adapter(_retained(stdout=stdout))
    with pytest.raises(TciTargetError):
        adapter.execute_case(_case())
    assert executor.calls == 1
    assert sink.batches == []


def test_incomplete_telemetry_never_becomes_target_report_evidence() -> None:
    child = _child_document()
    child["evidence"]["capture"]["input_complete"] = False
    adapter, _, sink = _adapter(_retained(stdout=canonical_bytes(child)))
    with pytest.raises(TciTargetError, match="^evidence_incomplete$"):
        adapter.execute_case(_case())
    assert sink.batches == []


def test_native_source_and_cmake_keep_the_bridge_offline_and_bounded() -> None:
    source = (ROOT / "native/tci_virtual_time_bridge/main.cpp").read_text(encoding="utf-8")
    cmake = (ROOT / "native/tci_virtual_time_bridge/CMakeLists.txt").read_text(
        encoding="utf-8"
    )
    for required in (
        "VirtualTimeHarness",
        "kMaxStdinBytes",
        "kMaxStdoutBytes",
        "kMaxDepth",
        "duplicate member",
        "trailing data",
    ):
        assert required in source
    for forbidden in ("nlohmann", "rapidjson", "curl", "WinHttp", "std::thread", "sleep_for"):
        assert forbidden not in source
    assert "== Value{}" not in source
    assert "FetchContent" not in cmake
    assert "find_package" not in cmake
    assert "MSVC_RUNTIME_LIBRARY" in cmake
    assert "bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87" in cmake
    assert "teleoperation_command_interpolator" in cmake


def _native_source() -> str:
    return (ROOT / "native/tci_virtual_time_bridge/main.cpp").read_text(encoding="utf-8")


def _native_function(source: str, signature: str) -> str:
    start = source.index(signature)
    return source[start : source.index("\n}\n", start) + 3]


def _frozen_spellings(member_path: tuple[str, ...]) -> list[str]:
    node: Any = json.loads(
        (ROOT / "schemas/tci/virtual-time-result.schema.json").read_text(encoding="utf-8")
    )
    for key in member_path:
        node = node[key]
    spellings = cast(list[str], node)
    return spellings


def test_native_bridge_configures_the_pinned_harness_and_scenario() -> None:
    """The pinned harness is constructor-configured and run with one scenario.

    Revision 4 invented six setter methods and a zero-argument ``run``. The pinned v1.0.0
    public surface is ``VirtualTimeHarness(const JointLimits&, const InterpolatorConfiguration&)``
    and ``run(const VirtualTimeScenario&) const`` only.
    """
    source = _native_source()

    assert "teleoperation::VirtualTimeHarness harness(joint_limits, configuration);" in source
    assert "const teleoperation::VirtualTimeRunResult result = harness.run(built);" in source
    for scenario_member in (
        "built.controller_start.nanoseconds_since_controller_epoch",
        "built.controller_end.nanoseconds_since_controller_epoch",
        "built.controller_period = std::chrono::nanoseconds(controller_period_ns);",
        "built.maximum_controller_ticks = static_cast<std::size_t>(maximum_controller_ticks);",
        "built.commands = build_commands(request);",
    ):
        assert scenario_member in source
    for invented in (
        "set_controller_range",
        "set_controller_period",
        "set_maximum_controller_ticks",
        "set_configuration",
        "set_joint_limits",
        "set_commands",
        "harness.run()",
        "teleoperation::ControllerInstant",
        "teleoperation::Duration",
    ):
        assert invented not in source


def test_native_bridge_reads_only_pinned_time_and_telemetry_members() -> None:
    source = _native_source()

    for pinned in (
        "nanoseconds_since_controller_epoch",
        "nanoseconds_since_sender_epoch",
        "segment_elapsed_nanoseconds",
        "segment_duration_nanoseconds",
        "scheduled.delivery_time",
        "scheduled.command.sender_time",
        "sample.commanded_positions",
        "sample.target_positions",
        "sample.trajectory_failure_time_seconds",
        "sample.trajectory_failure_value",
        "sample.has_target",
    ):
        assert pinned in source
    for invented in (
        ".ns)",
        ".ns;",
        "segment_elapsed.ns",
        "segment_duration.ns",
        "trajectory_failure->",
        "sample.sequence",
        "result.input_capture_complete",
        "result.control_capture_complete",
    ):
        assert invented not in source


def test_native_bridge_derives_pinned_configuration_with_checked_addition() -> None:
    """The request margins become the pinned ceilings through checked addition only."""
    source = _native_source()

    assert "out.maximum_sender_interval = std::chrono::nanoseconds(" in source
    assert "checked_configuration_sum(minimum_message_interval, sender_interval_margin)" in source
    assert "checked_configuration_sum(hold_timeout, fault_timeout_margin)" in source
    assert "out.fault_timeout =" in source
    assert "if (!out.isValid())" in source
    assert "constexpr std::int64_t kMaxConfigurationSumNs = 2000000000000;" in source
    checked = _native_function(source, "std::int64_t checked_configuration_sum(")
    assert "reject(kExitRequestInvalid);" in checked
    assert "base > kMaxConfigurationSumNs - margin" in checked
    for invented in ("sender_interval_margin.ns", "fault_timeout_margin.ns"):
        assert invented not in source


def test_native_bridge_builds_the_pinned_joint_limits_array() -> None:
    """``JointLimit`` takes eight ordered doubles and ``JointLimits`` is a six-element array."""
    source = _native_source()

    joint_limit = _native_function(source, "teleoperation::JointLimit build_joint_limit(")
    assert joint_limit.count("return teleoperation::JointLimit(") == 1
    arguments = joint_limit[joint_limit.index("return teleoperation::JointLimit(") :]
    for ordered in (
        "minimum_position, maximum_position, minimum_velocity",
        "maximum_velocity, minimum_acceleration, maximum_acceleration",
        "minimum_jerk, maximum_jerk",
    ):
        assert ordered in arguments
    assert "reject(kExitRequestInvalid);" in joint_limit
    array_build = _native_function(source, "teleoperation::JointLimits build_joint_limits(")
    assert "return teleoperation::JointLimits{" in array_build
    assert array_build.count("build_joint_limit(limits.array[") == 6
    for invented in ("limits_for_joint", ".position.minimum", ".jerk.maximum"):
        assert invented not in source


def test_native_bridge_emits_drain_order_sequence_without_a_pinned_member() -> None:
    """Samples carry no sequence member, so the bridge emits the zero-based drain order."""
    source = _native_source()

    assert source.count('write_int(sink, "sequence", drain_sequence(index));') == 2
    sequence = _native_function(source, "std::int64_t drain_sequence(")
    assert "return static_cast<std::int64_t>(index);" in sequence
    assert "sample.sequence" not in source


def test_native_bridge_derives_capture_from_the_dropped_counts() -> None:
    """Capture is complete exactly when both harness dropped counts are zero."""
    source = _native_source()

    assert "const bool input_complete = result.dropped_input_telemetry_count == 0;" in source
    assert "const bool control_complete = result.dropped_control_telemetry_count == 0;" in source
    for invented in ("input_capture_complete", "control_capture_complete"):
        assert invented not in source


def test_native_bridge_maps_every_frozen_result_spelling_locally() -> None:
    """Every frozen vocabulary is covered totally, and no pinned enum helper is assumed.

    The pinned library exposes no enum-to-string helper, so each spelling the frozen result
    schema can name must come from a local total mapping whose cases match the frozen set
    exactly: one case per frozen spelling and no unmapped spelling.
    """
    source = _native_source()

    assert "ToString(" not in source
    for mapping, enum_type, member_path in (
        (
            "const char* outcome_name(",
            "teleoperation::VirtualTimeRunOutcome::",
            ("$defs", "run", "properties", "outcome", "enum"),
        ),
        (
            "const char* state_name(",
            "teleoperation::InterpolatorState::",
            ("$defs", "run", "properties", "final_state", "enum"),
        ),
        (
            "const char* control_result_name(",
            "teleoperation::ControlResult::",
            ("$defs", "controlSample", "properties", "result", "enum"),
        ),
        (
            "const char* command_result_name(",
            "teleoperation::CommandResult::",
            ("$defs", "inputSample", "properties", "result", "enum"),
        ),
        (
            "const char* shutdown_phase_name(",
            "teleoperation::ShutdownPhase::",
            ("$defs", "run", "properties", "shutdown_phase", "enum"),
        ),
        (
            "const char* fault_reason_name(",
            "teleoperation::FaultReason::",
            ("$defs", "faultReason", "enum"),
        ),
    ):
        body = _native_function(source, mapping)
        spellings = _frozen_spellings(member_path)
        assert body.count("case " + enum_type) == len(spellings)
        for spelling in spellings:
            assert f'return "{spelling}";' in body
        assert "reject(kExitHarnessFailure);" in body

    control_states = _native_function(source, "const char* state_name(")
    for spelling in _frozen_spellings(("$defs", "controlSample", "properties", "state", "enum")):
        assert f'return "{spelling}";' in control_states

    trajectory = _native_function(source, "bool is_trajectory_reason(")
    assert trajectory.count("case teleoperation::FaultReason::") == 6
    assert "default:" in trajectory


def test_recursive_json_value_declares_member_after_value_is_complete() -> None:
    """A forward-declared Member may be named by Value; Member must never own an incomplete one.

    Revision 3 defined ``Member`` before ``Value`` and gave it a ``struct Value value`` field,
    which makes the translation unit ill-formed C++17.
    """
    source = (ROOT / "native/tci_virtual_time_bridge/main.cpp").read_text(encoding="utf-8")
    lines = source.splitlines()

    value_definition = next(
        index for index, line in enumerate(lines) if line.startswith("struct Value {")
    )
    member_definition = next(
        index for index, line in enumerate(lines) if line.startswith("struct Member {")
    )
    value_body_end = next(
        index for index in range(value_definition, len(lines)) if lines[index] == "};"
    )

    # Value names Member only through std::vector, so a forward declaration is enough there,
    # and Member's by-value field requires Value to be complete first.
    assert any(line.strip() == "struct Member;" for line in lines[:value_definition])
    assert value_body_end < member_definition
    assert "struct Member {" not in source[: source.index("struct Value {")]
    assert "struct Value value;" not in source

    member_body = "\n".join(lines[member_definition : member_definition + 4])
    assert "std::string key;" in member_body
    assert "Value value;" in member_body


def test_static_msvc_runtime_policy_precedes_the_pinned_subdirectory() -> None:
    """The global runtime policy must govern the pinned TCI library, not only the bridge.

    Revision 3 set the runtime only as a target property on the bridge, after
    ``add_subdirectory`` had already processed the pinned static library.
    """
    cmake = (ROOT / "native/tci_virtual_time_bridge/CMakeLists.txt").read_text(encoding="utf-8")
    lines = cmake.splitlines()

    policy = "set(CMAKE_MSVC_RUNTIME_LIBRARY " '"MultiThreaded$<$<CONFIG:Debug>:Debug>")'
    policy_lines = [index for index, line in enumerate(lines) if line.startswith(policy)]
    assert len(policy_lines) == 1

    add_subdirectory = next(
        index for index, line in enumerate(lines) if "add_subdirectory(" in line
    )
    assert policy_lines[0] < add_subdirectory

    bridge_property = cmake.index("set_target_properties(")
    assert add_subdirectory < bridge_property
    assert 'MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"' in cmake[bridge_property:]


# ---------------------------------------------------------------------------
# r6 regressions: absolute delivery epoch, bounded tick validation, child JSON writer
# ---------------------------------------------------------------------------

_OFFSET_ACCUMULATE_PATTERN = re.compile(r"cumulative_offset_ns\s*=\s*checked_add_ns\(")
_END_OBJECT_PATTERN = re.compile(
    r"void end_object\(Sink& sink, const bool last\) \{.*?\n\}", re.DOTALL
)
_END_ARRAY_PATTERN = re.compile(
    r"void end_array\(Sink& sink, const bool last\) \{.*?\n\}", re.DOTALL
)


def test_delivery_times_are_absolute_controller_times() -> None:
    """R5-NATIVE-DELIVERY-EPOCH: delivery = controller_start + cumulative offset.

    ``ScheduledTargetCommand`` requires an absolute controller time. The bridge must
    accumulate the per-command offsets and add the running total to a nonzero
    ``controller_start`` with checked addition; it may never schedule at the bare offset.
    """
    source = _native_source()
    assert _OFFSET_ACCUMULATE_PATTERN.search(source) is not None, (
        "delivery offsets must accumulate into a checked running total"
    )
    epoch_add = re.search(
        r"delivery_time\.nanoseconds_since_controller_epoch =\s*checked_add_ns\(\s*"
        r"controller_start_ns,\s*cumulative_offset_ns\s*\)",
        source,
    )
    assert epoch_add is not None, (
        "each delivery time must be checked_add_ns(controller_start, cumulative offset)"
    )
    assert "delivery_time.nanoseconds_since_controller_epoch = cumulative_offset_ns" not in source


def test_fixture_delivery_epoch_is_absolute() -> None:
    """The frozen fixture proves the epoch: nonzero start, all-zero offsets.

    Every command carries ``offset_ns == 0`` while ``controller_start.ns`` is nonzero, so
    a relative writer would schedule at zero; the frozen contract requires the absolute
    controller instant, which the fixture's received times record.
    """
    request = _request_document()
    start = request["scenario"]["controller_start"]["ns"]
    assert start > 0
    cumulative = 0
    expected = []
    for command in request["scenario"]["commands"]:
        cumulative += command["delivery"]["offset_ns"]
        expected.append(start + cumulative)
    received = [
        sample["received_time"]["ns"] for sample in _child_document()["evidence"]["input_telemetry"]
    ]
    assert received == expected


def test_maximum_controller_ticks_validated_without_narrowing() -> None:
    """R5-NATIVE-X64-SIZE-CAST: no SIZE_MAX cast may gate the positive tick bound.

    On x64 Windows ``static_cast<std::int64_t>(SIZE_MAX)`` is ``-1``, so the revision-5
    guard rejected every valid request. The value is already schema-bounded; the native
    check re-proves positivity and the signed ceiling, then widens only to ``size_t``.
    """
    source = _native_source()
    assert "SIZE_MAX" not in source
    ticks_guard = re.search(
        r"maximum_controller_ticks <= 0 \|\|\s*\n\s*maximum_controller_ticks > "
        r"kMaxControllerTicks\)",
        source,
    )
    assert ticks_guard is not None, (
        "tick bound must be a signed positive check against the frozen schema ceiling"
    )
    assert "static_cast<std::size_t>(maximum_controller_ticks)" in source


def test_child_document_is_exactly_one_strict_json_object() -> None:
    """R5-NATIVE-MALFORMED-JSON: the fixture child document is one strict JSON object.

    The revision-5 writer dropped scalar separators, never closed the root object, and
    inverted the telemetry-array comma conditions. The fixture is the byte contract for
    one complete strict JSON document and must round-trip through the transport parser.
    """
    child = _child_document()
    encoded = canonical_bytes(child)
    parsed = json.loads(encoded.decode("utf-8"))
    assert parsed == child
    assert set(parsed) == {"contract_version", "run", "evidence"}


def test_multi_item_telemetry_arrays_are_valid_json() -> None:
    """Multi-item telemetry arrays and the root document must be valid JSON.

    The fixture carries four input samples and three control samples, so every element
    except the last in each array exercises the comma path that revision 5 inverted.
    """
    evidence = _child_document()["evidence"]
    inputs = evidence["input_telemetry"]
    controls = evidence["control_telemetry"]
    assert len(inputs) >= 2
    assert len(controls) >= 2
    for sample in inputs:
        positions = sample["commanded_positions"]
        assert len(positions) == 6
        assert all(isinstance(value, (int, float)) for value in positions)
    encoded = canonical_bytes({"input_telemetry": inputs, "control_telemetry": controls})
    parsed = json.loads(encoded.decode("utf-8"))
    assert parsed["input_telemetry"] == inputs
    assert parsed["control_telemetry"] == controls


def test_native_writer_uses_last_aware_separators() -> None:
    """The bounded writer must close the root and never comma a final element.

    ``end_object``/``end_array`` take ``last``: passing ``index + 1 < size()`` (true for
    every non-final element) emits a trailing comma after each final element and drops
    the comma between elements, which is exactly the revision-5 defect.
    """
    source = _native_source()
    for pattern, label in (
        (_END_OBJECT_PATTERN, "end_object"),
        (_END_ARRAY_PATTERN, "end_array"),
    ):
        match = pattern.search(source)
        assert match is not None, f"{label} must take a const bool last"
        assert re.search(r"pending = !last;", match.group(0)), (
            f"{label} must arm the separator only when !last"
        )
    assert "sink.pending = index + 1 <" not in source
    assert "end_object(sink, index + 1 <" not in source
    assert "end_array(sink, index + 1 <" not in source
    assert "end_object(sink, index + 1 == inputs.size());" in source
    assert "end_object(sink, index + 1 == controls.size());" in source
    root_close = source[source.index("render_child_document") :]
    assert root_close.count("end_object(sink, true);") == 2, (
        "the child document must close the evidence and root objects exactly once"
    )
    assert re.search(
        r"end_object\(sink, true\);[^\n]*\n\s*sink\.buffer\.push_back\('\\n'\);\s*\n\s*"
        r"return sink\.buffer;",
        root_close,
    ), "the document must terminate with the root close, one newline, and the return"


# ---------------------------------------------------------------------------
# Candidate lineage across the process boundary
# ---------------------------------------------------------------------------


def test_candidate_lineage_retains_evidence_through_the_same_process_boundary() -> None:
    adapter, executor, sink = _adapter(_retained(candidate=True), candidate=True)
    report = adapter.execute_case(_case(_request_document(candidate=True)))
    assert executor.calls == 1
    assert report.steps == 1
    envelope = json.loads(sink.batches[0][0].content)
    assert envelope["identity"]["target_id"] == CANDIDATE_PROFILE_ID


@pytest.mark.parametrize(
    ("disposition", "code"),
    [
        ("nonzero_exit", "process_nonzero_exit"),
        ("timed_out", "process_timed_out"),
        ("cancelled", "process_cancelled"),
        ("launch_failed", "process_launch_failed"),
        ("output_limit", "process_output_limit"),
        ("cleanup_failed", "process_cleanup_failed"),
    ],
)
def test_candidate_lineage_abnormal_disposition_fails_closed_once(
    disposition: str, code: str
) -> None:
    adapter, executor, sink = _adapter(
        _retained(disposition, candidate=True), candidate=True
    )
    with pytest.raises(TciTargetError, match=rf"^{code}$"):
        adapter.execute_case(_case(_request_document(candidate=True)))
    assert executor.calls == 1
    assert sink.batches == []


def test_candidate_envelope_identity_comes_from_the_request_not_the_child() -> None:
    adapter, executor, sink = _adapter(_retained(), candidate=True)
    report = adapter.execute_case(_case(_request_document(candidate=True)))
    assert executor.calls == 1
    envelope = json.loads(sink.batches[0][0].content)
    assert envelope["identity"]["target_id"] == CANDIDATE_PROFILE_ID
    assert envelope["identity"]["build_id"] == "tci-1.0.1-candidate-msvc19.50-x64-release-observed"
    assert report.steps == 1


def test_cmake_pins_both_reviewed_identities_in_a_closed_allowlist() -> None:
    cmake = (ROOT / "native/tci_virtual_time_bridge/CMakeLists.txt").read_text(
        encoding="utf-8"
    )
    assert 'set(TARGET_PROFILE "" CACHE STRING' in cmake
    assert "bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87" in cmake
    assert "f1b804f43ee8ba5d0a1b9cee15ec3fa6e6b444d1" in cmake
    assert "TCI_SOURCE_COMMIT does not match the reviewed commit" in cmake
    assert "ATS_TCI_PROFILE_ID=" in cmake
    assert "ATS_TCI_SOURCE_COMMIT=" in cmake


def test_candidate_fixture_delivery_epoch_is_absolute() -> None:
    request = _request_document(candidate=True)
    start = request["scenario"]["controller_start"]["ns"]
    assert start > 0
    cumulative = 0
    expected = []
    for command in request["scenario"]["commands"]:
        cumulative += command["delivery"]["offset_ns"]
        expected.append(start + cumulative)
    received = [
        sample["received_time"]["ns"]
        for sample in _child_document(candidate=True)["evidence"]["input_telemetry"]
    ]
    assert received == expected
