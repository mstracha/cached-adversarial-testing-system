"""Deterministic, content-bound TCI virtual-time scenario corpus.

Two corpus versions are published from this module.

``1.0``
    The frozen corpus first shipped with TASK-015 revision 2. Its bytes stay immutable, so its two
    known defects stay reachable: the normal motion is not dynamically feasible under the frozen
    joint limits, and the builder text says ten cases while eleven are emitted.

``2.0``
    The repaired baseline. It declares exactly eleven ordered scenarios, uses constant-position
    fixtures except in the dedicated trajectory probe, and carries only expectations the pinned
    target can mechanically reach.
"""

from __future__ import annotations

import copy
import json
import math
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final, NamedTuple

from adversarial_testing.schema.canonical import canonical_bytes, canonical_digest

CORPUS_ID: Final = "tci-virtual-time-corpus-v1"
CORPUS_VERSION: Final = "1.0"
CONTRACT_VERSION: Final = "1.0"
PROFILE_DIGEST: Final = (
    "3fc9e38ce3610bdd6a67a787eccc61ef2cee1734e4b0ebf4b7908c84be985820"
)
MAX_DOCUMENT_BYTES: Final = 1_048_576
MAX_SCENARIOS: Final = 64
MAX_PROPERTIES_PER_SCENARIO: Final = 8
MAX_JSON_DEPTH: Final = 32
MAX_JSON_STRING_CHARS: Final = 512
MAX_JSON_COLLECTION_ITEMS: Final = 4096
MAX_JSON_INTEGER_MAGNITUDE: Final = 2**63 - 1
MAX_JSON_FLOAT_MAGNITUDE: Final = 1_000_000_000_000_000.0

PROPERTY_IDS: Final = (
    "tci.normal_completion",
    "tci.sender_interval_boundary",
    "tci.sender_ordering",
    "tci.position_range",
    "tci.excessive_sender_gap",
    "tci.holding_timeout",
    "tci.tick_ceiling",
    "tci.telemetry_accounting",
    "tci.terminal_reconciliation",
    "tci.replay_determinism",
)
PROPERTY_CATALOG_DIGEST: Final = canonical_digest(list(PROPERTY_IDS))

# The pinned v1.0.0 interpolator keeps a four-command lookahead window and leaves `buffering` only
# once four commands are retained, so a rejected command must be replaced by an extra accepted
# command before a later state can legitimately be expected.
STARTUP_BUFFER_COMMANDS: Final = 4
# The active segment is built from the middle two commands of a chronologically ordered
# four-command window, which supplies one derivative-context command on each side.
INTERPOLATION_WINDOW_COMMANDS: Final = 4
SEGMENT_START_OFFSET: Final = 1
SEGMENT_END_OFFSET: Final = 2
# The pinned segment is a quintic polynomial with rest-to-rest position, velocity, acceleration,
# and jerk boundary conditions, so its interior peaks are fixed multiples of the segment average
# rate: 15/8 for velocity, 10/sqrt(3) for acceleration, and 60 for jerk.
QUINTIC_PEAK_VELOCITY_RATIO: Final = 1.875
QUINTIC_PEAK_ACCELERATION_RATIO: Final = 5.773502691896258
QUINTIC_PEAK_JERK_RATIO: Final = 60.0

_CATALOG_KEYS = frozenset(
    {
        "schema_version",
        "corpus_id",
        "corpus_version",
        "contract_version",
        "profile_digest",
        "property_catalog_digest",
        "scenarios",
    }
)
_RECORD_KEYS = frozenset({"scenario_id", "properties", "scenario", "expectation"})
_EXPECTATION_KEYS = frozenset(
    {
        "process_disposition",
        "run_outcome",
        "final_state",
        "fault_reason",
        "input_results",
    }
)
_MANIFEST_KEYS = frozenset(
    {
        "schema_version",
        "corpus_id",
        "corpus_version",
        "contract_digest",
        "profile_digest",
        "property_catalog_digest",
        "corpus_digest",
        "scenario_digests",
    }
)
_MANIFEST_SCENARIO_KEYS = frozenset({"scenario_id", "digest"})
_INPUT_RESULTS = frozenset(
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
_ACCEPTED: Final = "accepted"
_JOINT_COUNT: Final = 6
_FINAL_STATES: Final = frozenset({"buffering", "running", "holding", "faulted"})
_DERIVATIVES: Final = ("velocity", "acceleration", "jerk")
_NS_PER_SECOND: Final = 1_000_000_000.0


class CorpusError(ValueError):
    """The corpus or its manifest is malformed, unbound, or non-canonical."""


def _closed(value: Mapping[str, Any], keys: frozenset[str], label: str) -> None:
    if set(value) != keys:
        raise CorpusError(f"{label} members differ from the closed contract")


def _validate_json_limits(value: object, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise CorpusError("JSON value exceeds the depth limit")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if len(value) > MAX_JSON_STRING_CHARS:
            raise CorpusError("JSON string exceeds the character limit")
        return
    if isinstance(value, int):
        if abs(value) > MAX_JSON_INTEGER_MAGNITUDE:
            raise CorpusError("JSON integer exceeds the magnitude limit")
        return
    if isinstance(value, float):
        if not math.isfinite(value) or abs(value) > MAX_JSON_FLOAT_MAGNITUDE:
            raise CorpusError("JSON number is non-finite or exceeds the magnitude limit")
        return
    if isinstance(value, list):
        if len(value) > MAX_JSON_COLLECTION_ITEMS:
            raise CorpusError("JSON array exceeds the item limit")
        for item in value:
            _validate_json_limits(item, depth + 1)
        return
    if isinstance(value, Mapping):
        if len(value) > MAX_JSON_COLLECTION_ITEMS:
            raise CorpusError("JSON object exceeds the member limit")
        for key, item in value.items():
            if not isinstance(key, str):
                raise CorpusError("JSON object keys must be strings")
            _validate_json_limits(key, depth + 1)
            _validate_json_limits(item, depth + 1)
        return
    raise CorpusError("value is not representable as bounded JSON")


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CorpusError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def parse_document(data: bytes) -> dict[str, Any]:
    """Parse one bounded UTF-8 JSON object while rejecting duplicate members."""
    if not isinstance(data, bytes):
        raise TypeError("document must be bytes")
    if not data or len(data) > MAX_DOCUMENT_BYTES:
        raise CorpusError("document byte length is outside the bounded range")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_object_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CorpusError("document is not strict UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise CorpusError("document must be a JSON object")
    _validate_json_limits(value)
    canonical_bytes(value)
    return value


def _expectation(
    *,
    run_outcome: str,
    final_state: str,
    fault_reason: str,
    input_results: list[str],
) -> dict[str, Any]:
    return {
        "process_disposition": "exited",
        "run_outcome": run_outcome,
        "final_state": final_state,
        "fault_reason": fault_reason,
        "input_results": input_results,
    }


def _record(
    scenario: dict[str, Any], properties: tuple[str, ...], expectation: dict[str, Any]
) -> dict[str, Any]:
    return {
        "scenario_id": scenario["scenario_id"],
        "properties": list(properties),
        "scenario": scenario,
        "expectation": expectation,
    }


# ---------------------------------------------------------------------------
# Deterministic feasibility preflight
# ---------------------------------------------------------------------------


def _number(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CorpusError(f"{label} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise CorpusError(f"{label} must be finite")
    return number


def _integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CorpusError(f"{label} must be an integer")
    return value


def _joint_limits(scenario: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    interpolator = scenario["interpolator"]
    if not isinstance(interpolator, Mapping):
        raise CorpusError("interpolator must be an object")
    limits = interpolator["joint_limits"]
    if not isinstance(limits, list) or len(limits) != _JOINT_COUNT:
        raise CorpusError("scenario must carry exactly six joint limits")
    result: list[Mapping[str, Any]] = []
    for limit in limits:
        if not isinstance(limit, Mapping):
            raise CorpusError("joint limit must be an object")
        result.append(limit)
    return result


def _limit_bound(limit: Mapping[str, Any], derivative: str) -> tuple[float, float]:
    bound = limit[derivative]
    if not isinstance(bound, Mapping):
        raise CorpusError(f"{derivative} limit must be an object")
    minimum = _number(bound["minimum"], f"{derivative} minimum")
    maximum = _number(bound["maximum"], f"{derivative} maximum")
    return minimum, maximum


def _command_positions(command: Any, label: str) -> list[float]:
    if not isinstance(command, Mapping):
        raise CorpusError(f"{label} must be an object")
    values = command["joint_positions"]
    if not isinstance(values, list) or len(values) != _JOINT_COUNT:
        raise CorpusError(f"{label} must carry exactly six joint positions")
    return [_number(value, f"{label} joint position") for value in values]


def _command_sender_ns(command: Any, label: str) -> int:
    if not isinstance(command, Mapping):
        raise CorpusError(f"{label} must be an object")
    sender_time = command["sender_time"]
    if not isinstance(sender_time, Mapping):
        raise CorpusError(f"{label} sender time must be an object")
    return _integer(sender_time["ns"], f"{label} sender time")


def retained_command_indices(
    scenario: Mapping[str, Any], expectation: Mapping[str, Any]
) -> tuple[int, ...]:
    """Return the command positions the expectation expects the target to retain.

    A rejected command is never interpolated, so it must not contribute to the feasibility
    preflight. The retained count is also what makes a terminal state reachable.
    """
    if not isinstance(scenario, Mapping):
        raise CorpusError("scenario must be an object")
    if not isinstance(expectation, Mapping):
        raise CorpusError("expectation must be an object")
    _closed(expectation, _EXPECTATION_KEYS, "expectation")
    results = expectation["input_results"]
    if not isinstance(results, list) or any(item not in _INPUT_RESULTS for item in results):
        raise CorpusError("expectation input results are malformed")
    commands = scenario["commands"]
    if not isinstance(commands, list) or len(results) > len(commands):
        raise CorpusError("expectation has more input results than scenario commands")
    return tuple(index for index, result in enumerate(results) if result == _ACCEPTED)


def quintic_peak_derivatives(
    step: float, delta_seconds: float
) -> tuple[float, float, float]:
    """Return the peak velocity, acceleration, and jerk of a rest-to-rest quintic segment."""
    if delta_seconds <= 0.0:
        raise CorpusError("segment duration must be strictly positive")
    return (
        QUINTIC_PEAK_VELOCITY_RATIO * step / delta_seconds,
        QUINTIC_PEAK_ACCELERATION_RATIO * step / delta_seconds**2,
        QUINTIC_PEAK_JERK_RATIO * step / delta_seconds**3,
    )


def validate_scenario_feasibility(
    scenario: Mapping[str, Any], retained: Iterable[int]
) -> None:
    """Prove the constructed segment semantics stay inside the configured joint limits.

    The check is pure arithmetic over the scenario document: it neither imports nor launches the
    native target. Only retained commands can enter an interpolation window, so rejected commands
    are excluded. Every retained commanded position must sit inside its own configured position
    range, retained sender times must advance strictly, and every pinned four-command window must
    keep the peak derivative of its rest-to-rest quintic segment inside the configured limits.

    An average-velocity check alone is insufficient: the quintic interior peaks are 15/8, 10/sqrt(3),
    and 60 times the segment average rate, average acceleration, and average jerk. A
    constant-position fixture has a zero window span, so all three peaks are identically zero and
    the preflight is satisfied trivially.
    """
    if not isinstance(scenario, Mapping):
        raise CorpusError("scenario must be an object")
    commands = scenario["commands"]
    if not isinstance(commands, list) or not commands:
        raise CorpusError("scenario must carry at least one command")
    limits = _joint_limits(scenario)
    for joint, limit in enumerate(limits):
        for derivative in ("position", *_DERIVATIVES):
            minimum, maximum = _limit_bound(limit, derivative)
            if minimum > maximum:
                raise CorpusError(f"joint {joint} {derivative} limit ordering is invalid")
    indices = tuple(retained)
    if len(set(indices)) != len(indices):
        raise CorpusError("retained command indices must be unique")
    if any(index < 0 or index >= len(commands) for index in indices):
        raise CorpusError("retained command index is out of range")
    positions = [_command_positions(commands[i], f"command {i}") for i in indices]
    sender_ns = [_command_sender_ns(commands[i], f"command {i}") for i in indices]
    for order, values in enumerate(positions):
        for joint, position in enumerate(values):
            minimum, maximum = _limit_bound(limits[joint], "position")
            if not minimum <= position <= maximum:
                raise CorpusError(
                    f"retained command {order} joint {joint} position {position} is outside "
                    f"[{minimum}, {maximum}]"
                )
    for order in range(1, len(sender_ns)):
        if sender_ns[order] <= sender_ns[order - 1]:
            raise CorpusError("retained command sender time must advance strictly")
    window = INTERPOLATION_WINDOW_COMMANDS
    for start in range(len(positions) - window + 1):
        first = start + SEGMENT_START_OFFSET
        last = start + SEGMENT_END_OFFSET
        delta_seconds = float(sender_ns[last] - sender_ns[first]) / _NS_PER_SECOND
        # The whole window, not only the two segment endpoints, bounds the derivative context the
        # pinned estimator feeds into the quintic boundary conditions.
        span = max(
            abs(positions[inner][joint] - positions[outer][joint])
            for inner in range(start, start + window)
            for outer in range(start, start + window)
            for joint in range(_JOINT_COUNT)
        )
        if span == 0.0:
            continue
        peaks = quintic_peak_derivatives(span, delta_seconds)
        for joint in range(_JOINT_COUNT):
            for derivative, magnitude in zip(_DERIVATIVES, peaks, strict=True):
                minimum, maximum = _limit_bound(limits[joint], derivative)
                if magnitude > max(abs(minimum), abs(maximum)):
                    raise CorpusError(
                        f"window {start} joint {joint} quintic {derivative} peak {magnitude} "
                        "exceeds the configured limit"
                    )


# ---------------------------------------------------------------------------
# Reachability of the terminal expectation
# ---------------------------------------------------------------------------


def _configuration_bounds(
    scenario: Mapping[str, Any],
) -> tuple[int, int, int, int]:
    interpolator = scenario["interpolator"]
    if not isinstance(interpolator, Mapping):
        raise CorpusError("interpolator must be an object")
    configuration = interpolator["configuration"]
    if not isinstance(configuration, Mapping):
        raise CorpusError("interpolator configuration must be an object")
    minimum = _integer(
        configuration["minimum_message_interval_ns"], "minimum message interval"
    )
    margin = _integer(configuration["sender_interval_margin_ns"], "sender interval margin")
    hold = _integer(configuration["hold_timeout_ns"], "hold timeout")
    fault_margin = _integer(
        configuration["fault_timeout_margin_ns"], "fault timeout margin"
    )
    if minimum < 0 or margin <= 0 or hold <= 0 or fault_margin <= 0:
        raise CorpusError("interpolator configuration margins are invalid")
    return minimum, minimum + margin, hold, hold + fault_margin


def _delivered_ns(command: Any, label: str) -> int:
    if not isinstance(command, Mapping):
        raise CorpusError(f"{label} must be an object")
    delivery = command["delivery"]
    if not isinstance(delivery, Mapping):
        raise CorpusError(f"{label} delivery must be an object")
    return _integer(delivery["offset_ns"], f"{label} delivery offset")


def validate_admission_band(
    scenario: Mapping[str, Any], expectation: Mapping[str, Any]
) -> None:
    """Require each accepted command to sit inside the admission band from its predecessor.

    The pinned interpolator admits a command only when its interval from the immediately preceding
    received sender time is at least the configured minimum and no more than the derived maximum
    sender interval. A corpus that expects a command to be accepted while its own predecessor was
    also accepted and their interval is outside that band is internally inconsistent, so the
    preflight rejects it instead of shipping a guaranteed mismatch. A pair whose predecessor is
    expected to be rejected is exempt, because that predecessor is the deviation under test.
    """
    commands = scenario["commands"]
    results = expectation["input_results"]
    minimum, maximum, _, _ = _configuration_bounds(scenario)
    for index in range(1, len(results)):
        if results[index] != _ACCEPTED or results[index - 1] != _ACCEPTED:
            continue
        delta = _command_sender_ns(
            commands[index], f"command {index}"
        ) - _command_sender_ns(commands[index - 1], f"command {index - 1}")
        if delta < minimum or delta > maximum:
            raise CorpusError(
                f"accepted sender interval {delta} between commands {index - 1} and {index} is "
                f"outside the admission band [{minimum}, {maximum}]"
            )


def validate_terminal_timing(
    scenario: Mapping[str, Any], expectation: Mapping[str, Any]
) -> None:
    """Bind the expected terminal state to the derived hold and fault timeouts.

    The controller window ends a bounded time after the last delivery, so the pinned watchdog
    outcome is mechanically determined: at most the hold timeout leaves `running`, past the hold
    timeout and inside the derived fault timeout leaves `holding`, and past the fault timeout
    latches `receive_timeout`. A scenario with no expected ingress result takes a pre-loop early
    return, where no tick and therefore no timeout is evaluated, and a non-timeout fault reason is
    justified by its own ingress expectation instead.
    """
    results = expectation["input_results"]
    if not isinstance(results, list) or not results:
        return
    commands = scenario["commands"]
    if not isinstance(commands, list) or len(results) > len(commands):
        raise CorpusError("expectation has more input results than scenario commands")
    _, _, hold_timeout, fault_timeout = _configuration_bounds(scenario)
    delivered_ns = int(scenario["controller_start"]["ns"]) + sum(
        _delivered_ns(command, f"command {index}") for index, command in enumerate(commands)
    )
    staleness = int(scenario["controller_end"]["ns"]) - delivered_ns
    if staleness < 0:
        raise CorpusError("controller window must end at or after the last delivery")
    final_state = expectation["final_state"]
    fault_reason = expectation["fault_reason"]
    if final_state == "running":
        if not staleness <= hold_timeout:
            raise CorpusError(
                f"terminal state running needs staleness at most {hold_timeout}, got {staleness}"
            )
    elif final_state == "holding":
        if not hold_timeout < staleness <= fault_timeout:
            raise CorpusError(
                f"terminal state holding needs staleness in ({hold_timeout}, {fault_timeout}], "
                f"got {staleness}"
            )
    elif (
        final_state == "faulted"
        and fault_reason == "receive_timeout"
        and staleness <= fault_timeout
    ):
            raise CorpusError(
                f"receive timeout needs staleness past {fault_timeout}, got {staleness}"
            )


def _retained_sender_times_ns(
    scenario: Mapping[str, Any], retained: Iterable[int]
) -> tuple[int, ...]:
    commands = scenario["commands"]
    return tuple(
        sorted(_command_sender_ns(commands[index], f"command {index}") for index in retained)
    )


def _elapsed_window_ns(scenario: Mapping[str, Any]) -> int:
    """Return how long the controller window stays open after the last delivery."""
    delivered_ns = int(scenario["controller_start"]["ns"]) + sum(
        _delivered_ns(command, f"command {index}")
        for index, command in enumerate(scenario["commands"])
    )
    return int(scenario["controller_end"]["ns"]) - delivered_ns


def _interpolation_horizon_ns(sender_ns: Sequence[int]) -> int:
    """Return how long the retained commands can be interpolated, from the first of them.

    The pinned interpolator builds its active segment from the middle two commands of a
    chronologically ordered four-command window and needs the window's last command as trailing
    derivative context, so the last time it can still be interpolating is the third retained
    sender time counting from the end. A retained set with fewer than three commands can never
    leave `buffering`, so its horizon is empty.
    """
    if len(sender_ns) < INTERPOLATION_WINDOW_COMMANDS - SEGMENT_END_OFFSET:
        return 0
    return sender_ns[SEGMENT_START_OFFSET - INTERPOLATION_WINDOW_COMMANDS] - sender_ns[0]


def _sender_horizon_ns(sender_ns: Sequence[int]) -> int:
    """Return how long commands are still being supplied, from the first of them."""
    if not sender_ns:
        return 0
    return sender_ns[-1] - sender_ns[0]


def validate_interpolation_horizon(
    scenario: Mapping[str, Any], expectation: Mapping[str, Any]
) -> None:
    """Require the controller window to sit inside the horizon the commands actually provide.

    Two failure modes are rejected. A scenario expecting `running` must end its controller window
    strictly before the interpolation horizon its retained commands supply, otherwise the pinned
    target exhausts future commands and stops running before the window closes; rejected commands
    are accounted for first because they never extend a horizon. A timeout-attributed scenario
    must instead keep the sender horizon beyond the controller window and the command buffer
    unfilled, otherwise `holding` or `receive_timeout` could be attributed to an emptied
    interpolation buffer rather than to the derived hold or fault timeout. A non-timeout fault is
    justified by its own ingress expectation, and a scenario with no expected ingress result takes
    the pinned pre-loop early return, where neither horizon nor timeout is evaluated.
    """
    results = expectation["input_results"]
    if not isinstance(results, list) or not results:
        return
    retained = retained_command_indices(scenario, expectation)
    sender_ns = _retained_sender_times_ns(scenario, retained)
    window_ns = _elapsed_window_ns(scenario)
    if window_ns < 0:
        raise CorpusError("controller window must end at or after the last delivery")
    final_state = expectation["final_state"]
    if final_state == "running":
        horizon_ns = _interpolation_horizon_ns(sender_ns)
        if window_ns >= horizon_ns:
            raise CorpusError(
                f"terminal state running needs the controller window {window_ns} to end before "
                f"the interpolation horizon {horizon_ns}"
            )
    elif final_state == "holding" or expectation["fault_reason"] == "receive_timeout":
        horizon_ns = _sender_horizon_ns(sender_ns)
        if horizon_ns <= window_ns:
            raise CorpusError(
                f"watchdog terminal state {final_state} needs the sender horizon {horizon_ns} "
                f"to extend beyond the controller window {window_ns}"
            )
        if len(sender_ns) >= V2_INTERPOLATION_BUFFER_COMMANDS:
            raise CorpusError(
                f"watchdog terminal state {final_state} needs fewer than "
                f"{V2_INTERPOLATION_BUFFER_COMMANDS} retained commands"
            )


def validate_expectation_reachability(
    expectation: Mapping[str, Any], command_count: int
) -> None:
    """Reject a terminal state the pinned target cannot reach for the expected ingress results.

    The pinned v1.0.0 interpolator leaves `buffering` only after four commands are retained, so a
    scenario whose expected ingress results retain fewer than four commands cannot legitimately
    expect `running` or `holding` unless additional accepted commands are supplied.
    """
    if not isinstance(expectation, Mapping):
        raise CorpusError("expectation must be an object")
    _closed(expectation, _EXPECTATION_KEYS, "expectation")
    results = expectation["input_results"]
    if not isinstance(results, list) or any(item not in _INPUT_RESULTS for item in results):
        raise CorpusError("expectation input results are malformed")
    if isinstance(command_count, bool) or not isinstance(command_count, int):
        raise CorpusError("command count must be an integer")
    if command_count < 0:
        raise CorpusError("command count must be nonnegative")
    if len(results) > command_count:
        raise CorpusError("expectation has more input results than scenario commands")
    final_state = expectation["final_state"]
    if final_state not in _FINAL_STATES:
        raise CorpusError(f"unknown final state: {final_state}")
    retained = sum(1 for result in results if result == _ACCEPTED)
    if final_state in {"running", "holding"} and retained < STARTUP_BUFFER_COMMANDS:
        raise CorpusError(
            f"final state {final_state} needs {STARTUP_BUFFER_COMMANDS} retained commands, "
            f"got {retained}"
        )


# ---------------------------------------------------------------------------
# Corpus v1 (frozen)
# ---------------------------------------------------------------------------


def build_default_catalog(base_scenario: Mapping[str, Any]) -> dict[str, Any]:
    """Build the closed ten-case corpus from the frozen valid TASK-013 scenario."""
    base = copy.deepcopy(dict(base_scenario))
    records: list[dict[str, Any]] = []

    def case(
        suffix: str,
        properties: tuple[str, ...],
        expectation: dict[str, Any],
        mutate: Any = None,
    ) -> None:
        scenario = copy.deepcopy(base)
        scenario["scenario_id"] = f"tci-{suffix}"
        if mutate is not None:
            mutate(scenario)
        records.append(_record(scenario, properties, expectation))

    accepted = ["accepted"] * len(base["commands"])
    complete = _expectation(
        run_outcome="completed",
        final_state="running",
        fault_reason="none",
        input_results=accepted,
    )
    case("normal-completion", ("tci.normal_completion",), complete)

    def minimum_interval(scenario: dict[str, Any]) -> None:
        start = int(scenario["commands"][0]["sender_time"]["ns"])
        minimum = int(
            scenario["interpolator"]["configuration"]["minimum_message_interval_ns"]
        )
        for index, command in enumerate(scenario["commands"]):
            command["sender_time"]["ns"] = start + index * minimum

    case(
        "sender-minimum-boundary",
        ("tci.sender_interval_boundary",),
        complete,
        minimum_interval,
    )

    def below_minimum_interval(scenario: dict[str, Any]) -> None:
        minimum = int(
            scenario["interpolator"]["configuration"]["minimum_message_interval_ns"]
        )
        scenario["commands"][1]["sender_time"]["ns"] = (
            scenario["commands"][0]["sender_time"]["ns"] + minimum - 1
        )

    below_results = accepted.copy()
    below_results[1] = "rejected_interval_too_small"
    case(
        "sender-below-minimum",
        ("tci.sender_interval_boundary",),
        _expectation(
            run_outcome="completed",
            final_state="running",
            fault_reason="none",
            input_results=below_results,
        ),
        below_minimum_interval,
    )

    def duplicate_sender(scenario: dict[str, Any]) -> None:
        scenario["commands"][1]["sender_time"]["ns"] = scenario["commands"][0][
            "sender_time"
        ]["ns"]

    duplicate_results = accepted.copy()
    duplicate_results[1] = "rejected_duplicate_or_out_of_order"
    case(
        "duplicate-sender-time",
        ("tci.sender_ordering",),
        _expectation(
            run_outcome="completed",
            final_state="running",
            fault_reason="none",
            input_results=duplicate_results,
        ),
        duplicate_sender,
    )

    def out_of_order(scenario: dict[str, Any]) -> None:
        scenario["commands"][1]["sender_time"]["ns"] = (
            scenario["commands"][0]["sender_time"]["ns"] - 1
        )

    case(
        "out-of-order-sender-time",
        ("tci.sender_ordering",),
        _expectation(
            run_outcome="completed",
            final_state="running",
            fault_reason="none",
            input_results=duplicate_results,
        ),
        out_of_order,
    )

    def out_of_range(scenario: dict[str, Any]) -> None:
        scenario["commands"][1]["joint_positions"][0] = 100.0

    range_results = accepted.copy()
    range_results[1] = "rejected_position_out_of_range"
    case(
        "position-out-of-range",
        ("tci.position_range",),
        _expectation(
            run_outcome="completed",
            final_state="running",
            fault_reason="none",
            input_results=range_results,
        ),
        out_of_range,
    )

    def excessive_gap(scenario: dict[str, Any]) -> None:
        config = scenario["interpolator"]["configuration"]
        maximum = int(config["minimum_message_interval_ns"]) + int(
            config["sender_interval_margin_ns"]
        )
        scenario["commands"][1]["sender_time"]["ns"] = (
            scenario["commands"][0]["sender_time"]["ns"] + maximum + 1
        )

    gap_results = accepted.copy()
    gap_results[1] = "rejected_excessive_sender_gap"
    case(
        "excessive-sender-gap",
        ("tci.excessive_sender_gap",),
        _expectation(
            run_outcome="faulted",
            final_state="faulted",
            fault_reason="excessive_sender_gap",
            input_results=gap_results,
        ),
        excessive_gap,
    )

    def holding(scenario: dict[str, Any]) -> None:
        scenario["controller_end"]["ns"] = (
            scenario["controller_start"]["ns"] + 160_000_000
        )

    case(
        "holding-boundary",
        ("tci.holding_timeout",),
        _expectation(
            run_outcome="completed",
            final_state="holding",
            fault_reason="none",
            input_results=accepted,
        ),
        holding,
    )

    def receive_timeout(scenario: dict[str, Any]) -> None:
        scenario["controller_end"]["ns"] = (
            scenario["controller_start"]["ns"] + 510_000_000
        )

    case(
        "receive-timeout",
        ("tci.holding_timeout",),
        _expectation(
            run_outcome="faulted",
            final_state="faulted",
            fault_reason="receive_timeout",
            input_results=accepted,
        ),
        receive_timeout,
    )

    def tick_ceiling(scenario: dict[str, Any]) -> None:
        scenario["maximum_controller_ticks"] = 1

    case(
        "controller-tick-ceiling",
        ("tci.tick_ceiling", "tci.telemetry_accounting"),
        _expectation(
            run_outcome="controller_tick_limit_exceeded",
            final_state="buffering",
            fault_reason="none",
            input_results=[],
        ),
        tick_ceiling,
    )
    case(
        "terminal-replay",
        (
            "tci.telemetry_accounting",
            "tci.terminal_reconciliation",
            "tci.replay_determinism",
        ),
        complete,
    )

    return {
        "schema_version": "1.0",
        "corpus_id": CORPUS_ID,
        "corpus_version": CORPUS_VERSION,
        "contract_version": CONTRACT_VERSION,
        "profile_digest": PROFILE_DIGEST,
        "property_catalog_digest": PROPERTY_CATALOG_DIGEST,
        "scenarios": records,
    }


# ---------------------------------------------------------------------------
# Corpus v2 (repaired baseline)
# ---------------------------------------------------------------------------

V1_CORPUS_ID: Final = CORPUS_ID
V1_CORPUS_VERSION: Final = CORPUS_VERSION
V1_SCENARIO_COUNT: Final = 11
V1_SCENARIO_IDS: Final = (
    "tci-normal-completion",
    "tci-sender-minimum-boundary",
    "tci-sender-below-minimum",
    "tci-duplicate-sender-time",
    "tci-out-of-order-sender-time",
    "tci-position-out-of-range",
    "tci-excessive-sender-gap",
    "tci-holding-boundary",
    "tci-receive-timeout",
    "tci-controller-tick-ceiling",
    "tci-terminal-replay",
)

V2_CORPUS_ID: Final = "tci-virtual-time-corpus-v2"
V2_CORPUS_VERSION: Final = "2.0"
V2_SCENARIO_COUNT: Final = 11
V2_SCENARIO_IDS: Final = (
    "tci-normal-completion",
    "tci-sender-minimum-boundary",
    "tci-sender-below-minimum",
    "tci-sender-above-minimum",
    "tci-duplicate-sender-time",
    "tci-out-of-order-sender-time",
    "tci-position-out-of-range",
    "tci-excessive-sender-gap",
    "tci-holding-boundary",
    "tci-receive-timeout",
    "tci-tick-ceiling-terminal-replay",
)

# Every v2 command except the trajectory probe holds all six joints at this position, so velocity,
# acceleration, and jerk are identically zero and no trajectory-limit fault can mask the property
# under test. The value sits inside the narrowest frozen joint range.
V2_CONSTANT_POSITION: Final = 0.1
# The sender clock starts where the frozen fixture starts it. The pinned admission band for a
# consecutive accepted pair is [minimum_message_interval, minimum + sender_interval_margin], so
# every v2 spacing sits strictly inside that band: the default is twice the minimum interval, and
# the boundary scenarios use the minimum interval itself.
V2_SENDER_START_NS: Final = 5_000_000_000
V2_DEFAULT_SENDER_SPACING_NS: Final = 20_000_000
# The configured minimum interval and the derived maximum sender interval are read from the frozen
# fixture configuration; these constants only name the boundary offsets the corpus applies.
V2_BELOW_MINIMUM_OFFSET_NS: Final = -1
V2_ABOVE_MINIMUM_OFFSET_NS: Final = 1
# A controller window of 60 ms ends inside the 150 ms hold timeout and inside the interpolation
# horizon those scenarios construct, which is what makes `running` mechanically reachable. 151 ms
# passes the hold timeout but stays inside the 500 ms fault timeout, and 501 ms passes the fault
# timeout; both are one millisecond past their boundary so neither expectation rests on an
# equality the pinned comparison could resolve either way.
V2_RUNNING_CONTROLLER_SPAN_NS: Final = 60_000_000
V2_BOUNDARY_CONTROLLER_SPAN_NS: Final = 20_000_000
V2_HOLDING_CONTROLLER_SPAN_NS: Final = 151_000_000
V2_RECEIVE_TIMEOUT_CONTROLLER_SPAN_NS: Final = 501_000_000
# Command counts are derived from the horizon and retention each expectation needs, not from the
# minimum that merely leaves `buffering`: eight commands at the default spacing keep the
# interpolation horizon open through the 60 ms window, nine commands at the minimum interval do the
# same for the 20 ms boundary window, six commands with one rejection retain enough for a `running`
# expectation, and seven commands at the inclusive maximum sender interval hold the sender horizon
# open past the 501 ms fault window without filling the buffer.
V2_RUNNING_COMMANDS: Final = 8
V2_MINIMUM_BOUNDARY_COMMANDS: Final = 9
V2_DEVIATION_COMMANDS: Final = 6
V2_EXCESSIVE_GAP_COMMANDS: Final = 2
V2_WATCHDOG_COMMANDS: Final = 7
# The pinned v1.0.0 command buffer holds sixteen commands. A watchdog scenario that filled it
# could reach `holding` or `faulted` through `rejected_buffer_full` rather than through the
# timeout under test, so the watchdog preflight rejects a filled buffer.
V2_INTERPOLATION_BUFFER_COMMANDS: Final = 16
# The tick-ceiling scenario limits the run to one tick while its window needs thirty, so the
# pinned harness takes its pre-loop early return: zero ticks, zero delivered commands, and both
# telemetry arrays empty.
V2_TICK_CEILING_VALUE: Final = 1
# The single joint index the corpus perturbs when it needs an out-of-range position or a single
# moving joint.
V2_PROBED_JOINT: Final = 0
# The trajectory probe is the mechanical justification for the v2 constant-position rule. Its step
# and spacing are chosen so an average-velocity check passes while the quintic peak check fails:
# a 0.003 rad window span over 0.01 s is 0.3 rad/s average against a 2.0 rad/s limit, but the
# quintic acceleration peak is 10/sqrt(3) * 0.003 / 0.01**2 = 173 rad/s^2 against a 5.0 rad/s^2
# limit.
V2_TRAJECTORY_PROBE_COMMANDS: Final = 5
V2_TRAJECTORY_PROBE_STEP: Final = 0.001
V2_TRAJECTORY_PROBE_SPACING_NS: Final = 10_000_000


def _commands(count: int, spacing_ns: int) -> list[dict[str, Any]]:
    positions = [V2_CONSTANT_POSITION] * _JOINT_COUNT
    return [
        {
            "delivery": {"domain": "controller", "offset_ns": 0},
            "sender_time": {
                "domain": "sender",
                "ns": V2_SENDER_START_NS + index * spacing_ns,
            },
            "joint_positions": list(positions),
        }
        for index in range(count)
    ]


def _scenario(
    base_scenario: Mapping[str, Any],
    scenario_id: str,
    command_count: int,
    spacing_ns: int,
    controller_span_ns: int,
) -> dict[str, Any]:
    """Derive one v2 scenario document from the frozen TASK-013 scenario.

    Only the target-independent timing, configuration, and joint-limit sections are carried over;
    the commands are replaced by the conservative constant-position fixture and the controller
    window is set explicitly, so no v1 dynamics survive into v2.
    """
    scenario = copy.deepcopy(dict(base_scenario))
    scenario["scenario_id"] = scenario_id
    scenario["controller_end"] = {
        "domain": "controller",
        "ns": int(scenario["controller_start"]["ns"]) + controller_span_ns,
    }
    scenario["commands"] = _commands(command_count, spacing_ns)
    return scenario


def _set_sender(scenario: dict[str, Any], index: int, sender_ns: int) -> dict[str, Any]:
    scenario["commands"][index]["sender_time"]["ns"] = sender_ns
    return scenario


def _chain_sender(
    scenario: dict[str, Any], start_index: int, first_ns: int, spacing_ns: int
) -> dict[str, Any]:
    """Set the sender times from ``start_index`` onward to a strictly increasing chain.

    Deviation scenarios perturb one command and then resume the ordinary spacing, so the injected
    deviation stays the only admission-band edge in the scenario.
    """
    for offset, index in enumerate(range(start_index, len(scenario["commands"]))):
        _set_sender(scenario, index, first_ns + offset * spacing_ns)
    return scenario


def _rejected(results: list[str], index: int, reason: str) -> list[str]:
    results[index] = reason
    return results


def _deviation_scenario(
    base_scenario: Mapping[str, Any],
    scenario_id: str,
    second_sender_ns: int | None = None,
) -> dict[str, Any]:
    """Build one six-command scenario whose only deviation is command index 1.

    The command after the injected deviation resumes the ordinary spacing from the original sender
    epoch, so the deviation is never followed by a second admission-band edge. Resuming at the
    minimum interval instead would put every later accepted pair on the equality the pinned v1.0.0
    rejects, which alternates acceptance and rejection and destroys the retention the expected
    terminal state depends on.
    """
    scenario = _scenario(
        base_scenario,
        scenario_id,
        V2_DEVIATION_COMMANDS,
        V2_DEFAULT_SENDER_SPACING_NS,
        V2_BOUNDARY_CONTROLLER_SPAN_NS,
    )
    if second_sender_ns is not None:
        _set_sender(scenario, 1, second_sender_ns)
    return _chain_sender(
        scenario,
        2,
        V2_SENDER_START_NS + 2 * V2_DEFAULT_SENDER_SPACING_NS,
        V2_DEFAULT_SENDER_SPACING_NS,
    )


def build_v2_catalog(base_scenario: Mapping[str, Any]) -> dict[str, Any]:
    """Build the closed eleven-case corpus v2 from the frozen valid TASK-013 scenario.

    Only the target-independent scenario document is read from the frozen fixture; the process,
    executable, target, and build envelopes stay outside the corpus. Every retained command holds a
    constant joint position, and every record is checked for dynamic feasibility, interpolation
    horizon, and mechanical terminal reachability before it is returned.
    """
    configuration = base_scenario["interpolator"]["configuration"]
    minimum_interval = int(configuration["minimum_message_interval_ns"])
    maximum_sender_interval = minimum_interval + int(
        configuration["sender_interval_margin_ns"]
    )
    records: list[dict[str, Any]] = []

    def case(
        scenario: dict[str, Any],
        properties: tuple[str, ...],
        expectation: dict[str, Any],
    ) -> None:
        retained = retained_command_indices(scenario, expectation)
        validate_scenario_feasibility(scenario, retained)
        validate_admission_band(scenario, expectation)
        validate_terminal_timing(scenario, expectation)
        validate_interpolation_horizon(scenario, expectation)
        validate_expectation_reachability(expectation, len(scenario["commands"]))
        records.append(_record(scenario, properties, expectation))

    def accepted(count: int) -> list[str]:
        return [_ACCEPTED] * count

    def running(results: list[str]) -> dict[str, Any]:
        return _expectation(
            run_outcome="completed",
            final_state="running",
            fault_reason="none",
            input_results=results,
        )

    # 1. Normal completion. Eight commands at the ordinary spacing keep the interpolation horizon
    # open through 100 ms, so the 60 ms window ends well before future commands are exhausted.
    case(
        _scenario(
            base_scenario,
            "tci-normal-completion",
            V2_RUNNING_COMMANDS,
            V2_DEFAULT_SENDER_SPACING_NS,
            V2_RUNNING_CONTROLLER_SPAN_NS,
        ),
        ("tci.normal_completion", "tci.telemetry_accounting"),
        running(accepted(V2_RUNNING_COMMANDS)),
    )

    # 2. Exact-minimum boundary. Every sender interval equals the configured minimum. The pinned
    # design admits an interval that is not below the minimum, so the corpus expectation stays
    # inclusive and the pinned v1.0.0 equality rejection stays one candidate target finding. Nine
    # commands at the minimum interval still span the 20 ms window from the retained set.
    case(
        _scenario(
            base_scenario,
            "tci-sender-minimum-boundary",
            V2_MINIMUM_BOUNDARY_COMMANDS,
            minimum_interval,
            V2_BOUNDARY_CONTROLLER_SPAN_NS,
        ),
        ("tci.sender_interval_boundary", "tci.telemetry_accounting"),
        running(accepted(V2_MINIMUM_BOUNDARY_COMMANDS)),
    )

    # 3. One nanosecond below the minimum: the second command is rejected and the chain resumes at
    # the ordinary spacing from the original sender epoch, so the sub-minimum edge is the only
    # deviation and the five retained commands still span the window.
    below = _deviation_scenario(
        base_scenario,
        "tci-sender-below-minimum",
        V2_SENDER_START_NS + minimum_interval + V2_BELOW_MINIMUM_OFFSET_NS,
    )
    case(
        below,
        ("tci.sender_interval_boundary", "tci.telemetry_accounting"),
        running(
            _rejected(
                accepted(V2_DEVIATION_COMMANDS), 1, "rejected_interval_too_small"
            ),
        ),
    )

    # 4. One nanosecond above the minimum: all eight commands are accepted, which separates the
    # below/equal boundary from ordinary admission.
    case(
        _scenario(
            base_scenario,
            "tci-sender-above-minimum",
            V2_RUNNING_COMMANDS,
            minimum_interval + V2_ABOVE_MINIMUM_OFFSET_NS,
            V2_BOUNDARY_CONTROLLER_SPAN_NS,
        ),
        ("tci.sender_interval_boundary", "tci.telemetry_accounting"),
        running(accepted(V2_RUNNING_COMMANDS)),
    )

    # 5. Duplicate sender time: the repeat is rejected and the chain resumes at the ordinary
    # spacing from the original sender epoch.
    duplicate = _deviation_scenario(
        base_scenario, "tci-duplicate-sender-time", V2_SENDER_START_NS
    )
    case(
        duplicate,
        ("tci.sender_ordering", "tci.telemetry_accounting"),
        running(
            _rejected(
                accepted(V2_DEVIATION_COMMANDS),
                1,
                "rejected_duplicate_or_out_of_order",
            ),
        ),
    )

    # 6. Out-of-order sender time: the one-nanosecond regression is rejected and the chain resumes
    # at the ordinary spacing from the original sender epoch.
    out_of_order = _deviation_scenario(
        base_scenario,
        "tci-out-of-order-sender-time",
        V2_SENDER_START_NS + V2_BELOW_MINIMUM_OFFSET_NS,
    )
    case(
        out_of_order,
        ("tci.sender_ordering", "tci.telemetry_accounting"),
        running(
            _rejected(
                accepted(V2_DEVIATION_COMMANDS),
                1,
                "rejected_duplicate_or_out_of_order",
            ),
        ),
    )

    # 7. Out-of-range position: the offending command is rejected before it is retained, so the
    # rejected position never enters an interpolation window. Its sender time stays on the ordinary
    # chain, so the position is the only deviation.
    out_of_range = _deviation_scenario(
        base_scenario, "tci-position-out-of-range"
    )
    out_of_range["commands"][1]["joint_positions"][V2_PROBED_JOINT] = 100.0
    case(
        out_of_range,
        ("tci.position_range", "tci.telemetry_accounting"),
        running(
            _rejected(
                accepted(V2_DEVIATION_COMMANDS),
                1,
                "rejected_position_out_of_range",
            ),
        ),
    )

    # 8. Excessive sender gap: exactly two commands, because the implementation measures a gap from
    # the last accepted sender time, so a third command would repeat the same rejected gap instead
    # of isolating it. The scenario therefore holds one accepted input, one
    # rejected-excessive-sender-gap input, and the terminal excessive-gap fault.
    gap = _scenario(
        base_scenario,
        "tci-excessive-sender-gap",
        V2_EXCESSIVE_GAP_COMMANDS,
        V2_DEFAULT_SENDER_SPACING_NS,
        V2_RUNNING_CONTROLLER_SPAN_NS,
    )
    _set_sender(gap, 1, V2_SENDER_START_NS + maximum_sender_interval + 1)
    case(
        gap,
        ("tci.excessive_sender_gap", "tci.terminal_reconciliation"),
        _expectation(
            run_outcome="faulted",
            final_state="faulted",
            fault_reason="excessive_sender_gap",
            input_results=_rejected(
                accepted(V2_EXCESSIVE_GAP_COMMANDS),
                1,
                "rejected_excessive_sender_gap",
            ),
        ),
    )

    # 9. Holding boundary: seven commands at the inclusive maximum sender interval keep supplying
    # commands through 600 ms, so the 151 ms window can only be explained by the 150 ms hold
    # timeout and not by an emptied interpolation buffer.
    case(
        _scenario(
            base_scenario,
            "tci-holding-boundary",
            V2_WATCHDOG_COMMANDS,
            maximum_sender_interval,
            V2_HOLDING_CONTROLLER_SPAN_NS,
        ),
        ("tci.holding_timeout", "tci.terminal_reconciliation"),
        _expectation(
            run_outcome="completed",
            final_state="holding",
            fault_reason="none",
            input_results=accepted(V2_WATCHDOG_COMMANDS),
        ),
    )

    # 10. Receive timeout: the same seven commands at the same inclusive maximum sender interval,
    # with a window one millisecond past the 500 ms derived fault timeout.
    case(
        _scenario(
            base_scenario,
            "tci-receive-timeout",
            V2_WATCHDOG_COMMANDS,
            maximum_sender_interval,
            V2_RECEIVE_TIMEOUT_CONTROLLER_SPAN_NS,
        ),
        ("tci.holding_timeout", "tci.terminal_reconciliation"),
        _expectation(
            run_outcome="faulted",
            final_state="faulted",
            fault_reason="receive_timeout",
            input_results=accepted(V2_WATCHDOG_COMMANDS),
        ),
    )

    # 11. Controller-tick ceiling with terminal reconciliation and deterministic replay: the
    # ceiling is exhausted before the first tick, so no command is delivered and both telemetry
    # arrays are empty.
    tick_ceiling = _scenario(
        base_scenario,
        "tci-tick-ceiling-terminal-replay",
        STARTUP_BUFFER_COMMANDS,
        minimum_interval,
        V2_RUNNING_CONTROLLER_SPAN_NS,
    )
    tick_ceiling["maximum_controller_ticks"] = V2_TICK_CEILING_VALUE
    case(
        tick_ceiling,
        (
            "tci.tick_ceiling",
            "tci.telemetry_accounting",
            "tci.terminal_reconciliation",
            "tci.replay_determinism",
        ),
        _expectation(
            run_outcome="controller_tick_limit_exceeded",
            final_state="buffering",
            fault_reason="none",
            input_results=[],
        ),
    )
    assert len(records) == V2_SCENARIO_COUNT
    assert tuple(record["scenario_id"] for record in records) == V2_SCENARIO_IDS

    return {
        "schema_version": "1.0",
        "corpus_id": V2_CORPUS_ID,
        "corpus_version": V2_CORPUS_VERSION,
        "contract_version": CONTRACT_VERSION,
        "profile_digest": PROFILE_DIGEST,
        "property_catalog_digest": PROPERTY_CATALOG_DIGEST,
        "scenarios": records,
    }


def build_trajectory_probe_catalog(base_scenario: Mapping[str, Any]) -> dict[str, Any]:
    """Build the single-scenario trajectory probe that the v2 preflight must reject.

    This is deliberately not a published corpus version and its records are not preflighted here:
    it is the mechanical justification for the v2 constant-position rule. The motion is feasible on
    segment average velocity and infeasible on the pinned quintic acceleration and jerk peaks, so
    an average-velocity check alone would let it into a normal baseline.
    """
    scenario = _scenario(
        base_scenario,
        "tci-trajectory-quintic-probe",
        V2_TRAJECTORY_PROBE_COMMANDS,
        V2_TRAJECTORY_PROBE_SPACING_NS,
        V2_RUNNING_CONTROLLER_SPAN_NS,
    )
    for index, command in enumerate(scenario["commands"]):
        command["joint_positions"][V2_PROBED_JOINT] = (
            V2_CONSTANT_POSITION + index * V2_TRAJECTORY_PROBE_STEP
        )
    return {
        "schema_version": "1.0",
        "corpus_id": "tci-virtual-time-trajectory-probe",
        "corpus_version": V2_CORPUS_VERSION,
        "contract_version": CONTRACT_VERSION,
        "profile_digest": PROFILE_DIGEST,
        "property_catalog_digest": PROPERTY_CATALOG_DIGEST,
        "scenarios": [
            _record(
                scenario,
                ("tci.normal_completion",),
                _expectation(
                    run_outcome="completed",
                    final_state="running",
                    fault_reason="none",
                    input_results=[_ACCEPTED] * V2_TRAJECTORY_PROBE_COMMANDS,
                ),
            )
        ],
    }


# ---------------------------------------------------------------------------
# Version registry, validation, and manifests
# ---------------------------------------------------------------------------


class CorpusVersion(NamedTuple):
    """One published corpus version and the bindings that make it independent."""

    key: str
    corpus_id: str
    corpus_version: str
    scenario_count: int
    scenario_ids: tuple[str, ...]


CORPUS_VERSIONS: Final[Mapping[str, CorpusVersion]] = {
    "v1": CorpusVersion("v1", V1_CORPUS_ID, V1_CORPUS_VERSION, V1_SCENARIO_COUNT, V1_SCENARIO_IDS),
    "v2": CorpusVersion("v2", V2_CORPUS_ID, V2_CORPUS_VERSION, V2_SCENARIO_COUNT, V2_SCENARIO_IDS),
}
_VERSION_BY_ID: Final[Mapping[str, CorpusVersion]] = {
    version.corpus_id: version for version in CORPUS_VERSIONS.values()
}


#: The separately named candidate corpus manifest identity. It references the unchanged v2
#: catalog and binds the candidate profile; the published v1/v2 manifests are never re-emitted.
CANDIDATE_CORPUS_ID: Final = "tci-virtual-time-corpus-v2-candidate"
CANDIDATE_CORPUS_VERSION: Final = "2.0"
CANDIDATE_PROFILE_DIGEST: Final = (
    "2cd390ef2564586aeceb88221333a79bcc138053738e236e7c946eec989b7e7b"
)

#: The exact contract digest each closed lineage is allowed to bind: the canonical digest of the
#: frozen contract text together with that lineage's own request/result schema pair. Well-formed
#: but unrelated SHA-256 values are forgeries, so they are rejected, not merely shape-checked.
PUBLISHED_CONTRACT_DIGEST: Final = (
    "45c288fe93584b77e766c54dd22778f292cb51bc05b5ac3476ff8b18ce0113fa"
)
CANDIDATE_CONTRACT_DIGEST: Final = (
    "dc9210ac73d21b94b78c34aff6feca9d2be8f0cd58d5bf64555bb70d1bfa798f"
)


class ManifestLineage(NamedTuple):
    """One closed manifest identity and the corpus inventory it is allowed to reference.

    A lineage with ``corpus_id`` and ``corpus_version`` set to ``None`` mirrors the identity of the
    catalog it describes, which is how the two published manifests work. A lineage that overrides
    them names itself independently of the catalog while still binding that catalog's digest, so a
    candidate manifest can reference the unchanged v2 inventory without mutating it.

    ``contract_digest`` is the one contract identity the lineage may ever bind. A manifest cannot
    adopt another lineage's contract, and it cannot adopt a freshly computed contract of its own.
    """

    key: str
    corpus_id: str | None
    corpus_version: str | None
    profile_digest: str
    contract_digest: str
    base_corpus_key: str | None


PUBLISHED_MANIFEST_LINEAGE: Final[ManifestLineage] = ManifestLineage(
    key="published",
    corpus_id=None,
    corpus_version=None,
    profile_digest=PROFILE_DIGEST,
    contract_digest=PUBLISHED_CONTRACT_DIGEST,
    base_corpus_key=None,
)
CANDIDATE_MANIFEST_LINEAGE: Final[ManifestLineage] = ManifestLineage(
    key="candidate",
    corpus_id=CANDIDATE_CORPUS_ID,
    corpus_version=CANDIDATE_CORPUS_VERSION,
    profile_digest=CANDIDATE_PROFILE_DIGEST,
    contract_digest=CANDIDATE_CONTRACT_DIGEST,
    base_corpus_key="v2",
)
MANIFEST_LINEAGES: Final[Mapping[str, ManifestLineage]] = {
    lineage.key: lineage for lineage in (PUBLISHED_MANIFEST_LINEAGE, CANDIDATE_MANIFEST_LINEAGE)
}
CANDIDATE_MANIFEST_FILE_NAME: Final = "virtual-time-corpus.v2.v1.0.1-candidate.manifest.json"


def get_manifest_lineage(key: str) -> ManifestLineage:
    """Return the closed manifest lineage registered under ``key``."""
    try:
        return MANIFEST_LINEAGES[key]
    except KeyError as exc:
        raise CorpusError(f"unknown manifest lineage key: {key}") from exc


def _require_registered_lineage(lineage: ManifestLineage) -> None:
    """Reject any lineage that is not one of the two immutable registered lineages.

    ``ManifestLineage`` is a public ``NamedTuple``, so a caller can construct one with arbitrary
    field values. A structurally valid forgery must not be able to adopt a lineage key, borrow
    another lineage's pinned digests, or name an unregistered corpus identity, so every field is
    checked against the registered lineage carrying the same ``key``.
    """
    if not isinstance(lineage, ManifestLineage):
        raise CorpusError("manifest lineage must be a registered lineage")
    if not isinstance(lineage.key, str):
        raise CorpusError("manifest lineage key must be a string")
    registered = MANIFEST_LINEAGES.get(lineage.key)
    if registered is None:
        raise CorpusError(f"unknown manifest lineage key: {lineage.key}")
    if tuple(registered) != tuple(lineage):
        raise CorpusError("manifest lineage does not match the registered lineage")


def _lineage_identity(
    lineage: ManifestLineage, version: CorpusVersion
) -> tuple[str, str]:
    """Resolve the manifest corpus identity and reject a lineage bound to another inventory."""
    if lineage.base_corpus_key is not None and version.key != lineage.base_corpus_key:
        raise CorpusError("manifest lineage references an incompatible corpus version")
    if lineage.corpus_id is None or lineage.corpus_version is None:
        return version.corpus_id, version.corpus_version
    return lineage.corpus_id, lineage.corpus_version


def get_corpus_version(key: str) -> CorpusVersion:
    """Return the published corpus version registered under ``key``."""
    try:
        return CORPUS_VERSIONS[key]
    except KeyError as exc:
        raise CorpusError(f"unknown corpus version key: {key}") from exc


def corpus_file_names(key: str) -> tuple[str, str]:
    """Return the committed catalog and manifest file names for one corpus version."""
    stem = f"virtual-time-corpus.{get_corpus_version(key).key}"
    return (f"{stem}.json", f"{stem}.manifest.json")


def _version_for(catalog: Mapping[str, Any]) -> CorpusVersion:
    corpus_id = catalog["corpus_id"]
    version = _VERSION_BY_ID.get(corpus_id) if isinstance(corpus_id, str) else None
    if version is None:
        raise CorpusError("catalog identity is incompatible")
    return version


def build_manifest(
    catalog: Mapping[str, Any],
    contract_digest: str,
    *,
    lineage: ManifestLineage = PUBLISHED_MANIFEST_LINEAGE,
) -> dict[str, Any]:
    """Bind the exact corpus, ordered inventory, frozen contract, profile, and properties."""
    _require_registered_lineage(lineage)
    validate_catalog(catalog)
    if contract_digest != lineage.contract_digest:
        raise CorpusError("contract digest is not the pinned lineage contract digest")
    version = _version_for(catalog)
    corpus_id, corpus_version = _lineage_identity(lineage, version)
    records = catalog["scenarios"]
    return {
        "schema_version": "1.0",
        "corpus_id": corpus_id,
        "corpus_version": corpus_version,
        "contract_digest": contract_digest,
        "profile_digest": lineage.profile_digest,
        "property_catalog_digest": PROPERTY_CATALOG_DIGEST,
        "corpus_digest": canonical_digest(catalog),
        "scenario_digests": [
            {"scenario_id": record["scenario_id"], "digest": canonical_digest(record)}
            for record in records
        ],
    }


def validate_catalog(catalog: Mapping[str, Any]) -> None:
    """Validate the closed corpus envelope and its bounded ordered records."""
    if not isinstance(catalog, Mapping):
        raise CorpusError("catalog must be an object")
    _validate_json_limits(catalog)
    _closed(catalog, _CATALOG_KEYS, "catalog")
    version = _version_for(catalog)
    if catalog["schema_version"] != "1.0":
        raise CorpusError("catalog identity is incompatible")
    if catalog["corpus_version"] != version.corpus_version:
        raise CorpusError("catalog version is incompatible")
    if catalog["contract_version"] != CONTRACT_VERSION:
        raise CorpusError("contract version is incompatible")
    if catalog["profile_digest"] != PROFILE_DIGEST:
        raise CorpusError("profile digest is incompatible")
    if catalog["property_catalog_digest"] != PROPERTY_CATALOG_DIGEST:
        raise CorpusError("property catalog digest is incompatible")
    records = catalog["scenarios"]
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_SCENARIOS:
        raise CorpusError("scenario inventory is outside the bounded range")
    seen: set[str] = set()
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise CorpusError(f"scenario record {index} must be an object")
        _closed(record, _RECORD_KEYS, f"scenario record {index}")
        scenario_id = record["scenario_id"]
        scenario = record["scenario"]
        properties = record["properties"]
        expectation = record["expectation"]
        if not isinstance(scenario_id, str) or not scenario_id or len(scenario_id) > 128:
            raise CorpusError(f"scenario record {index} has an invalid id")
        if scenario_id in seen:
            raise CorpusError(f"duplicate scenario id: {scenario_id}")
        seen.add(scenario_id)
        if not isinstance(scenario, Mapping) or scenario.get("scenario_id") != scenario_id:
            raise CorpusError(f"scenario record {index} has mismatched content identity")
        if (
            not isinstance(properties, list)
            or not 1 <= len(properties) <= MAX_PROPERTIES_PER_SCENARIO
        ):
            raise CorpusError(f"scenario record {index} has invalid property references")
        if len(properties) != len(set(properties)) or any(
            item not in PROPERTY_IDS for item in properties
        ):
            raise CorpusError(f"scenario record {index} has unknown or duplicate properties")
        if not isinstance(expectation, Mapping):
            raise CorpusError(f"scenario record {index} expectation must be an object")
        _closed(expectation, _EXPECTATION_KEYS, f"scenario record {index} expectation")
        results = expectation["input_results"]
        for key in ("process_disposition", "run_outcome", "final_state", "fault_reason"):
            if not isinstance(expectation[key], str) or not 1 <= len(expectation[key]) <= 128:
                raise CorpusError(f"scenario record {index} has invalid expectation text")
        if expectation["process_disposition"] != "exited":
            raise CorpusError(f"scenario record {index} has unsupported disposition")
        if not isinstance(results, list) or len(results) > 4096:
            raise CorpusError(f"scenario record {index} has invalid input results")
        if any(result not in _INPUT_RESULTS for result in results):
            raise CorpusError(f"scenario record {index} has unknown input result")
        canonical_bytes(record)
    if version.key == "v2":
        _validate_v2_inventory(records)


def _validate_v2_inventory(records: list[Any]) -> None:
    """Bind the v2 declared count, exact ordered identifiers, and unique property coverage."""
    if len(records) != V2_SCENARIO_COUNT:
        raise CorpusError(
            f"corpus v2 declares {V2_SCENARIO_COUNT} scenarios, got {len(records)}"
        )
    identifiers = tuple(record["scenario_id"] for record in records)
    if identifiers != V2_SCENARIO_IDS:
        raise CorpusError("corpus v2 scenario inventory order or identity differs")
    covered = {item for record in records for item in record["properties"]}
    if covered != set(PROPERTY_IDS):
        raise CorpusError("corpus v2 does not cover every required property exactly once")


def validate_manifest(
    manifest: Mapping[str, Any],
    catalog: Mapping[str, Any],
    *,
    lineage: ManifestLineage = PUBLISHED_MANIFEST_LINEAGE,
) -> None:
    """Validate exact manifest bindings against the supplied corpus document."""
    _require_registered_lineage(lineage)
    if not isinstance(manifest, Mapping):
        raise CorpusError("manifest must be an object")
    _closed(manifest, _MANIFEST_KEYS, "manifest")
    version = _version_for(catalog)
    corpus_id, corpus_version = _lineage_identity(lineage, version)
    if manifest["schema_version"] != "1.0" or manifest["corpus_id"] != corpus_id:
        raise CorpusError("manifest identity is incompatible")
    if manifest["corpus_version"] != corpus_version:
        raise CorpusError("manifest version is incompatible")
    if manifest["profile_digest"] != lineage.profile_digest:
        raise CorpusError("manifest profile digest is incompatible")
    if manifest["property_catalog_digest"] != PROPERTY_CATALOG_DIGEST:
        raise CorpusError("manifest property catalog digest is incompatible")
    if manifest["contract_digest"] != lineage.contract_digest:
        raise CorpusError("manifest contract digest is not the pinned lineage contract digest")
    if manifest["corpus_digest"] != canonical_digest(catalog):
        raise CorpusError("corpus digest does not bind the supplied catalog")
    inventory = manifest["scenario_digests"]
    records = catalog["scenarios"]
    if not isinstance(inventory, list) or len(inventory) != len(records):
        raise CorpusError("manifest inventory length does not match the catalog")
    for index, (entry, record) in enumerate(zip(inventory, records, strict=True)):
        if not isinstance(entry, Mapping):
            raise CorpusError(f"manifest scenario {index} must be an object")
        _closed(entry, _MANIFEST_SCENARIO_KEYS, f"manifest scenario {index}")
        if entry["scenario_id"] != record["scenario_id"]:
            raise CorpusError(f"manifest scenario {index} is out of order")
        if entry["digest"] != canonical_digest(record):
            raise CorpusError(f"manifest scenario {index} digest mismatch")


def load_corpus_bytes(
    catalog_bytes: bytes,
    manifest_bytes: bytes,
    *,
    lineage: ManifestLineage = PUBLISHED_MANIFEST_LINEAGE,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load, validate, and detach a committed catalog and its exact manifest."""
    _require_registered_lineage(lineage)
    catalog = parse_document(catalog_bytes)
    manifest = parse_document(manifest_bytes)
    validate_catalog(catalog)
    validate_manifest(manifest, catalog, lineage=lineage)
    return copy.deepcopy(catalog), copy.deepcopy(manifest)


def load_scenarios(catalog: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    """Return detached records in the manifest-significant declared order."""
    validate_catalog(catalog)
    return tuple(copy.deepcopy(record) for record in catalog["scenarios"])
