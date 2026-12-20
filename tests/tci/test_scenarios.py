"""Regression tests for the closed deterministic TCI scenario corpus."""

from __future__ import annotations

import copy
import itertools
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from adversarial_testing.schema.canonical import canonical_bytes, canonical_digest
from adversarial_testing.tci.corpus import (
    CANDIDATE_CONTRACT_DIGEST as PINNED_CANDIDATE_CONTRACT_DIGEST,
)
from adversarial_testing.tci.corpus import (
    CANDIDATE_CORPUS_ID,
    CANDIDATE_CORPUS_VERSION,
    CANDIDATE_MANIFEST_FILE_NAME,
    CANDIDATE_MANIFEST_LINEAGE,
    CANDIDATE_PROFILE_DIGEST,
    MANIFEST_LINEAGES,
    MAX_SCENARIOS,
    PROFILE_DIGEST,
    PROPERTY_CATALOG_DIGEST,
    PROPERTY_IDS,
    PUBLISHED_MANIFEST_LINEAGE,
    STARTUP_BUFFER_COMMANDS,
    V1_SCENARIO_IDS,
    V2_BOUNDARY_CONTROLLER_SPAN_NS,
    V2_CONSTANT_POSITION,
    V2_CORPUS_ID,
    V2_CORPUS_VERSION,
    V2_DEVIATION_COMMANDS,
    V2_EXCESSIVE_GAP_COMMANDS,
    V2_HOLDING_CONTROLLER_SPAN_NS,
    V2_INTERPOLATION_BUFFER_COMMANDS,
    V2_MINIMUM_BOUNDARY_COMMANDS,
    V2_RECEIVE_TIMEOUT_CONTROLLER_SPAN_NS,
    V2_RUNNING_COMMANDS,
    V2_RUNNING_CONTROLLER_SPAN_NS,
    V2_SCENARIO_COUNT,
    V2_SCENARIO_IDS,
    V2_SENDER_START_NS,
    V2_WATCHDOG_COMMANDS,
    CorpusError,
    ManifestLineage,
    build_default_catalog,
    build_manifest,
    build_trajectory_probe_catalog,
    build_v2_catalog,
    corpus_file_names,
    get_corpus_version,
    get_manifest_lineage,
    load_corpus_bytes,
    load_scenarios,
    parse_document,
    quintic_peak_derivatives,
    retained_command_indices,
    validate_admission_band,
    validate_catalog,
    validate_expectation_reachability,
    validate_interpolation_horizon,
    validate_manifest,
    validate_scenario_feasibility,
    validate_terminal_timing,
)
from adversarial_testing.tci.corpus import (
    PUBLISHED_CONTRACT_DIGEST as PINNED_PUBLISHED_CONTRACT_DIGEST,
)

ROOT = Path(__file__).resolve().parents[2]
REQUEST = json.loads((ROOT / "tests/fixtures/tci/valid-request.json").read_text())
REQUEST_SCHEMA = json.loads(
    (ROOT / "schemas/tci/virtual-time-request.schema.json").read_text()
)
CONTRACT_DIGEST = canonical_digest(
    {
        "contract": (ROOT / "docs/contracts/tci-process-v1.md").read_text(),
        "request_schema": REQUEST_SCHEMA,
        "result_schema": json.loads(
            (ROOT / "schemas/tci/virtual-time-result.schema.json").read_text()
        ),
    }
)
CANDIDATE_CONTRACT_DIGEST = canonical_digest(
    {
        "contract": (ROOT / "docs/contracts/tci-process-v1.md").read_text(),
        "request_schema": json.loads(
            (
                ROOT / "schemas/tci/virtual-time-request-v1.0.1-candidate.schema.json"
            ).read_text()
        ),
        "result_schema": json.loads(
            (ROOT / "schemas/tci/virtual-time-result-v1.0.1-candidate.schema.json").read_text()
        ),
    }
)


def _catalog() -> dict[str, Any]:
    return build_default_catalog(REQUEST["scenario"])


def _bytes(value: object) -> bytes:
    return canonical_bytes(value) + b"\n"


def test_catalog_is_ordered_unique_bounded_and_covers_every_property() -> None:
    catalog = _catalog()
    records = catalog["scenarios"]
    validate_catalog(catalog)
    assert 10 <= len(records) <= MAX_SCENARIOS
    assert len({record["scenario_id"] for record in records}) == len(records)
    covered = {item for record in records for item in record["properties"]}
    assert covered == set(PROPERTY_IDS)
    forbidden = {"target", "build", "executable", "process", "environment", "path"}
    assert all(forbidden.isdisjoint(record) for record in records)


def test_every_scenario_is_valid_under_frozen_request_schema() -> None:
    validator = Draft202012Validator(REQUEST_SCHEMA)
    for record in _catalog()["scenarios"]:
        request = copy.deepcopy(REQUEST)
        request["scenario"] = record["scenario"]
        assert list(validator.iter_errors(request)) == []


def test_manifest_round_trip_is_deterministic_and_detached() -> None:
    catalog = _catalog()
    manifest = build_manifest(catalog, CONTRACT_DIGEST)
    first = load_corpus_bytes(_bytes(catalog), _bytes(manifest))
    second = load_corpus_bytes(_bytes(catalog), _bytes(manifest))
    assert canonical_bytes(first) == canonical_bytes(second)
    loaded = load_scenarios(first[0])
    loaded[0]["expectation"]["final_state"] = "faulted"
    assert catalog["scenarios"][0]["expectation"]["final_state"] != "faulted"


def test_manifest_binds_corpus_order_and_content() -> None:
    catalog = _catalog()
    manifest = build_manifest(catalog, CONTRACT_DIGEST)
    changed = copy.deepcopy(catalog)
    changed["scenarios"][0]["expectation"]["final_state"] = "holding"
    with pytest.raises(CorpusError, match="corpus digest"):
        validate_manifest(manifest, changed)
    reordered = copy.deepcopy(catalog)
    reordered["scenarios"].reverse()
    with pytest.raises(CorpusError, match="corpus digest"):
        validate_manifest(manifest, reordered)
    assert canonical_digest(changed) != canonical_digest(catalog)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda value: value.update({"unknown": True}),
        lambda value: value["scenarios"][0].update({"unknown": True}),
        lambda value: value["scenarios"][0].update(properties=["tci.unknown"]),
        lambda value: value.update(scenarios=value["scenarios"] * (MAX_SCENARIOS + 1)),
    ],
)
def test_catalog_rejects_unknown_members_references_and_bounds(mutation: Any) -> None:
    catalog = _catalog()
    mutation(catalog)
    with pytest.raises(CorpusError):
        validate_catalog(catalog)


def test_parser_rejects_duplicate_members_invalid_utf8_and_oversize() -> None:
    with pytest.raises(CorpusError, match="duplicate"):
        parse_document(b'{"schema_version":"1.0","schema_version":"1.0"}')
    with pytest.raises(CorpusError, match="UTF-8"):
        parse_document(b"\xff")
    with pytest.raises(CorpusError, match="byte length"):
        parse_document(b" " * 1_048_577)


@pytest.mark.parametrize(
    "value",
    [
        {"text": "x" * 513},
        {"integer": 2**63},
        {"array": list(range(4097))},
        {"nested": [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]},
    ],
)
def test_parser_rejects_unbounded_nested_json(value: object) -> None:
    with pytest.raises(CorpusError):
        parse_document(json.dumps(value).encode())


def test_mapping_insertion_order_does_not_change_catalog_identity() -> None:
    catalog = _catalog()
    reversed_catalog = dict(reversed(list(catalog.items())))
    assert canonical_bytes(catalog) == canonical_bytes(reversed_catalog)
    assert canonical_digest(catalog) == canonical_digest(reversed_catalog)


def test_committed_catalog_and_manifest_match_the_builder() -> None:
    catalog_path = ROOT / "catalogs/tci/virtual-time-corpus.v1.json"
    manifest_path = ROOT / "catalogs/tci/virtual-time-corpus.v1.manifest.json"
    catalog, manifest = load_corpus_bytes(catalog_path.read_bytes(), manifest_path.read_bytes())
    assert catalog == _catalog()
    assert manifest == build_manifest(catalog, CONTRACT_DIGEST)


V1_CATALOG_PATH = ROOT / "catalogs/tci/virtual-time-corpus.v1.json"
V1_MANIFEST_PATH = ROOT / "catalogs/tci/virtual-time-corpus.v1.manifest.json"
V2_CATALOG_PATH = ROOT / "catalogs/tci/virtual-time-corpus.v2.json"
V2_MANIFEST_PATH = ROOT / "catalogs/tci/virtual-time-corpus.v2.manifest.json"


def _v2_catalog() -> dict[str, Any]:
    return build_v2_catalog(REQUEST["scenario"])


def _retained(expectation: dict[str, Any]) -> int:
    return sum(1 for item in expectation["input_results"] if item == "accepted")


def test_v1_and_v2_are_independent_versions() -> None:
    v1 = _catalog()
    v2 = _v2_catalog()
    validate_catalog(v1)
    validate_catalog(v2)
    assert (v1["corpus_id"], v1["corpus_version"]) == (
        "tci-virtual-time-corpus-v1",
        "1.0",
    )
    assert (v2["corpus_id"], v2["corpus_version"]) == (
        "tci-virtual-time-corpus-v2",
        "2.0",
    )
    assert canonical_bytes(v1) != canonical_bytes(v2)
    assert corpus_file_names("v1") == (
        "virtual-time-corpus.v1.json",
        "virtual-time-corpus.v1.manifest.json",
    )
    assert corpus_file_names("v2") == (
        "virtual-time-corpus.v2.json",
        "virtual-time-corpus.v2.manifest.json",
    )
    assert get_corpus_version("v2").scenario_count == V2_SCENARIO_COUNT
    assert get_corpus_version("v1").scenario_ids == V1_SCENARIO_IDS
    assert get_corpus_version("v2").scenario_ids == V2_SCENARIO_IDS
    with pytest.raises(CorpusError, match="unknown corpus version"):
        get_corpus_version("v3")


def test_v2_declares_manifest_and_generated_counts_all_agree() -> None:
    catalog = _v2_catalog()
    manifest = build_manifest(catalog, CONTRACT_DIGEST)
    assert V2_SCENARIO_COUNT == 11
    assert len(catalog["scenarios"]) == V2_SCENARIO_COUNT
    assert len(manifest["scenario_digests"]) == V2_SCENARIO_COUNT
    assert len(load_scenarios(catalog)) == V2_SCENARIO_COUNT
    assert manifest["corpus_id"] == V2_CORPUS_ID
    assert manifest["corpus_version"] == V2_CORPUS_VERSION


def test_v2_inventory_order_and_property_coverage_are_exact() -> None:
    records = _v2_catalog()["scenarios"]
    assert tuple(record["scenario_id"] for record in records) == V2_SCENARIO_IDS
    assert len(set(V2_SCENARIO_IDS)) == V2_SCENARIO_COUNT
    covered = {item for record in records for item in record["properties"]}
    assert covered == set(PROPERTY_IDS)
    for record in records:
        assert len(record["properties"]) == len(set(record["properties"]))


@pytest.mark.parametrize(
    "mutation",
    [
        lambda records: records.pop(),
        lambda records: records.append(copy.deepcopy(records[0])),
        lambda records: records.reverse(),
        lambda records: records.__setitem__(
            0, {**records[0], "scenario_id": "tci-other"}
        ),
    ],
)
def test_v2_rejects_any_inventory_deviation(mutation: Any) -> None:
    catalog = _v2_catalog()
    mutation(catalog["scenarios"])
    with pytest.raises(CorpusError):
        validate_catalog(catalog)


def test_v2_regeneration_is_byte_identical() -> None:
    first = _bytes(_v2_catalog())
    second = _bytes(_v2_catalog())
    assert first == second
    manifest_a = _bytes(build_manifest(_v2_catalog(), CONTRACT_DIGEST))
    manifest_b = _bytes(build_manifest(_v2_catalog(), CONTRACT_DIGEST))
    assert manifest_a == manifest_b
    assert first == V2_CATALOG_PATH.read_bytes()
    assert manifest_a == V2_MANIFEST_PATH.read_bytes()


def test_committed_v2_catalog_and_manifest_match_the_builder() -> None:
    catalog, manifest = load_corpus_bytes(
        V2_CATALOG_PATH.read_bytes(), V2_MANIFEST_PATH.read_bytes()
    )
    assert catalog == _v2_catalog()
    assert manifest == build_manifest(catalog, CONTRACT_DIGEST)
    assert all(
        entry["digest"] == canonical_digest(record)
        for entry, record in zip(
            manifest["scenario_digests"], catalog["scenarios"], strict=True
        )
    )


def test_v1_bytes_are_untouched_by_the_v2_baseline() -> None:
    v1_catalog, v1_manifest = load_corpus_bytes(
        V1_CATALOG_PATH.read_bytes(), V1_MANIFEST_PATH.read_bytes()
    )
    assert v1_catalog == _catalog()
    assert v1_manifest == build_manifest(v1_catalog, CONTRACT_DIGEST)
    assert _bytes(v1_catalog) == V1_CATALOG_PATH.read_bytes()
    assert _bytes(v1_manifest) == V1_MANIFEST_PATH.read_bytes()
    assert len(v1_catalog["scenarios"]) == 11


def test_every_v2_scenario_is_valid_under_frozen_request_schema() -> None:
    validator = Draft202012Validator(REQUEST_SCHEMA)
    for record in _v2_catalog()["scenarios"]:
        request = copy.deepcopy(REQUEST)
        request["scenario"] = record["scenario"]
        assert list(validator.iter_errors(request)) == []


def test_v2_non_trajectory_scenarios_hold_constant_positions() -> None:
    for record in _v2_catalog()["scenarios"]:
        commands = record["scenario"]["commands"]
        positions = [tuple(command["joint_positions"]) for command in commands]
        constant = (V2_CONSTANT_POSITION,) * 6
        if record["scenario_id"] == "tci-position-out-of-range":
            deviant = [index for index, item in enumerate(positions) if item != constant]
            assert deviant == [1], record["scenario_id"]
        else:
            assert set(positions) == {constant}, record["scenario_id"]


def test_v2_preflight_proves_quintic_feasibility_not_average_velocity() -> None:
    peaks = quintic_peak_derivatives(0.003, 0.01)
    average_velocity = 0.003 / 0.01
    assert average_velocity < 2.0
    assert peaks[0] == pytest.approx(0.5625)
    assert peaks[1] > 5.0 and peaks[2] > 14.0
    probe = build_trajectory_probe_catalog(REQUEST["scenario"])["scenarios"][0]
    retained = retained_command_indices(probe["scenario"], probe["expectation"])
    with pytest.raises(CorpusError, match="quintic acceleration peak"):
        validate_scenario_feasibility(probe["scenario"], retained)
    for record in _v2_catalog()["scenarios"]:
        retained = retained_command_indices(record["scenario"], record["expectation"])
        validate_scenario_feasibility(record["scenario"], retained)


def test_v2_preflight_rejects_out_of_band_and_infeasible_retention() -> None:
    record = _v2_catalog()["scenarios"][0]
    scenario = copy.deepcopy(record["scenario"])
    expectation = copy.deepcopy(record["expectation"])
    scenario["commands"][1]["sender_time"]["ns"] += 10_000_000_000
    with pytest.raises(CorpusError, match="admission band"):
        validate_admission_band(scenario, expectation)
    scenario = copy.deepcopy(record["scenario"])
    scenario["commands"][1]["joint_positions"][0] = 900.0
    with pytest.raises(CorpusError, match="outside"):
        validate_scenario_feasibility(scenario, range(4))


def test_v2_terminal_timing_binds_the_expected_final_state() -> None:
    for record in _v2_catalog()["scenarios"]:
        validate_terminal_timing(record["scenario"], record["expectation"])
    holding = next(
        record
        for record in _v2_catalog()["scenarios"]
        if record["scenario_id"] == "tci-holding-boundary"
    )
    too_early = copy.deepcopy(holding["scenario"])
    too_early["controller_end"]["ns"] = (
        too_early["controller_start"]["ns"] + V2_RUNNING_CONTROLLER_SPAN_NS
    )
    with pytest.raises(CorpusError, match="holding needs staleness"):
        validate_terminal_timing(too_early, holding["expectation"])
    timeout = next(
        record
        for record in _v2_catalog()["scenarios"]
        if record["scenario_id"] == "tci-receive-timeout"
    )
    too_late = copy.deepcopy(timeout["scenario"])
    too_late["controller_end"]["ns"] = too_late["controller_start"]["ns"]
    with pytest.raises(CorpusError, match="receive timeout needs staleness"):
        validate_terminal_timing(too_late, timeout["expectation"])


def test_v2_rejects_unreachable_terminal_states() -> None:
    with pytest.raises(CorpusError, match="retained commands"):
        validate_expectation_reachability(
            {
                "process_disposition": "exited",
                "run_outcome": "completed",
                "final_state": "running",
                "fault_reason": "none",
                "input_results": ["accepted", "rejected_interval_too_small", "accepted", "accepted"],
            },
            4,
        )
    with pytest.raises(CorpusError, match="retained commands"):
        validate_expectation_reachability(
            {
                "process_disposition": "exited",
                "run_outcome": "completed",
                "final_state": "holding",
                "fault_reason": "none",
                "input_results": ["accepted"] * 3,
            },
            3,
        )
    with pytest.raises(CorpusError, match="more input results"):
        validate_expectation_reachability(
            {
                "process_disposition": "exited",
                "run_outcome": "completed",
                "final_state": "buffering",
                "fault_reason": "none",
                "input_results": ["accepted"] * 3,
            },
            2,
        )
    with pytest.raises(CorpusError, match="unknown final state"):
        validate_expectation_reachability(
            {
                "process_disposition": "exited",
                "run_outcome": "completed",
                "final_state": "stopped",
                "fault_reason": "none",
                "input_results": ["accepted"] * 4,
            },
            4,
        )


def test_every_v2_expectation_is_reachable_after_retention_accounting() -> None:
    for record in _v2_catalog()["scenarios"]:
        expectation = record["expectation"]
        results = expectation["input_results"]
        assert len(results) <= len(record["scenario"]["commands"])
        retained = _retained(expectation)
        if expectation["final_state"] in {"running", "holding"}:
            assert retained >= STARTUP_BUFFER_COMMANDS, record["scenario_id"]
        if expectation["run_outcome"] == "controller_tick_limit_exceeded":
            assert results == []
            assert expectation["final_state"] == "buffering"


def test_v2_minimum_boundary_expectations_are_below_equal_and_above() -> None:
    records = {
        record["scenario_id"]: record for record in _v2_catalog()["scenarios"]
    }
    minimum = int(
        REQUEST["scenario"]["interpolator"]["configuration"][
            "minimum_message_interval_ns"
        ]
    )

    def intervals(scenario_id: str) -> list[int]:
        commands = records[scenario_id]["scenario"]["commands"]
        return [
            right["sender_time"]["ns"] - left["sender_time"]["ns"]
            for left, right in itertools.pairwise(commands)
        ]

    assert set(intervals("tci-sender-minimum-boundary")) == {minimum}
    assert records["tci-sender-minimum-boundary"]["expectation"]["input_results"] == [
        "accepted"
    ] * V2_MINIMUM_BOUNDARY_COMMANDS
    assert intervals("tci-sender-above-minimum") == [minimum + 1] * (
        V2_RUNNING_COMMANDS - 1
    )
    assert records["tci-sender-above-minimum"]["expectation"]["input_results"] == [
        "accepted"
    ] * V2_RUNNING_COMMANDS
    below = intervals("tci-sender-below-minimum")
    assert below[0] == minimum - 1
    assert records["tci-sender-below-minimum"]["expectation"]["input_results"][1] == (
        "rejected_interval_too_small"
    )


def _records_by_id() -> dict[str, dict[str, Any]]:
    return {record["scenario_id"]: record for record in _v2_catalog()["scenarios"]}


def _configuration(name: str) -> int:
    return int(REQUEST["scenario"]["interpolator"]["configuration"][name])


def _senders(scenario_id: str) -> list[int]:
    commands = _records_by_id()[scenario_id]["scenario"]["commands"]
    return [int(command["sender_time"]["ns"]) for command in commands]


def _span(scenario_id: str) -> int:
    record = _records_by_id()[scenario_id]
    scenario = record["scenario"]
    return int(scenario["controller_end"]["ns"]) - int(scenario["controller_start"]["ns"])


def _chain(first_ns: int, spacing_ns: int, count: int) -> list[int]:
    return [first_ns + index * spacing_ns for index in range(count)]


def test_v2_command_counts_retention_spans_states_and_faults_are_exact() -> None:
    minimum = _configuration("minimum_message_interval_ns")
    maximum = minimum + _configuration("sender_interval_margin_ns")
    default = 20_000_000
    ordinary = {
        "tci-normal-completion": (V2_RUNNING_COMMANDS, default),
        "tci-sender-minimum-boundary": (V2_MINIMUM_BOUNDARY_COMMANDS, minimum),
        "tci-sender-above-minimum": (V2_RUNNING_COMMANDS, minimum + 1),
    }
    for scenario_id, (count, spacing) in ordinary.items():
        assert _senders(scenario_id) == _chain(V2_SENDER_START_NS, spacing, count)
        assert _span(scenario_id) == (
            V2_RUNNING_CONTROLLER_SPAN_NS
            if scenario_id == "tci-normal-completion"
            else V2_BOUNDARY_CONTROLLER_SPAN_NS
        )
    deviation = {
        "tci-sender-below-minimum": "rejected_interval_too_small",
        "tci-duplicate-sender-time": "rejected_duplicate_or_out_of_order",
        "tci-out-of-order-sender-time": "rejected_duplicate_or_out_of_order",
        "tci-position-out-of-range": "rejected_position_out_of_range",
    }
    for scenario_id, reason in deviation.items():
        record = _records_by_id()[scenario_id]
        senders = _senders(scenario_id)
        assert len(senders) == V2_DEVIATION_COMMANDS, scenario_id
        assert senders[0] == V2_SENDER_START_NS, scenario_id
        assert senders[2:] == _chain(
            V2_SENDER_START_NS + 2 * default, default, V2_DEVIATION_COMMANDS - 2
        ), scenario_id
        assert record["expectation"]["input_results"] == [
            "accepted",
            reason,
            *["accepted"] * (V2_DEVIATION_COMMANDS - 2),
        ], scenario_id
        assert _retained(record["expectation"]) == V2_DEVIATION_COMMANDS - 1
        assert _span(scenario_id) == V2_BOUNDARY_CONTROLLER_SPAN_NS, scenario_id
        assert record["expectation"]["final_state"] == "running", scenario_id
    gap = _records_by_id()["tci-excessive-sender-gap"]
    assert _senders("tci-excessive-sender-gap") == [
        V2_SENDER_START_NS,
        V2_SENDER_START_NS + maximum + 1,
    ]
    assert len(_senders("tci-excessive-sender-gap")) == V2_EXCESSIVE_GAP_COMMANDS
    assert gap["expectation"]["input_results"] == [
        "accepted",
        "rejected_excessive_sender_gap",
    ]
    assert gap["expectation"]["final_state"] == "faulted"
    assert gap["expectation"]["fault_reason"] == "excessive_sender_gap"
    assert gap["expectation"]["run_outcome"] == "faulted"
    for scenario_id, span in (
        ("tci-holding-boundary", V2_HOLDING_CONTROLLER_SPAN_NS),
        ("tci-receive-timeout", V2_RECEIVE_TIMEOUT_CONTROLLER_SPAN_NS),
    ):
        record = _records_by_id()[scenario_id]
        assert _senders(scenario_id) == _chain(
            V2_SENDER_START_NS, maximum, V2_WATCHDOG_COMMANDS
        ), scenario_id
        assert _span(scenario_id) == span, scenario_id
        assert _retained(record["expectation"]) == V2_WATCHDOG_COMMANDS, scenario_id
    assert _records_by_id()["tci-holding-boundary"]["expectation"][
        "final_state"
    ] == "holding"
    timeout = _records_by_id()["tci-receive-timeout"]
    assert timeout["expectation"]["final_state"] == "faulted"
    assert timeout["expectation"]["fault_reason"] == "receive_timeout"
    ceiling = _records_by_id()["tci-tick-ceiling-terminal-replay"]
    assert len(ceiling["scenario"]["commands"]) == STARTUP_BUFFER_COMMANDS
    assert ceiling["scenario"]["maximum_controller_ticks"] == 1
    assert ceiling["expectation"]["input_results"] == []
    assert ceiling["expectation"]["final_state"] == "buffering"
    assert ceiling["expectation"]["run_outcome"] == "controller_tick_limit_exceeded"
    assert _span("tci-tick-ceiling-terminal-replay") == V2_RUNNING_CONTROLLER_SPAN_NS


def test_v2_running_expectations_end_strictly_before_their_horizon() -> None:
    for record in _v2_catalog()["scenarios"]:
        validate_interpolation_horizon(record["scenario"], record["expectation"])
        expectation = record["expectation"]
        if expectation["final_state"] != "running":
            continue
        retained = _retained(expectation)
        assert retained >= STARTUP_BUFFER_COMMANDS, record["scenario_id"]
        senders = sorted(
            int(command["sender_time"]["ns"])
            for index, command in enumerate(record["scenario"]["commands"])
            if expectation["input_results"][index] == "accepted"
        )
        # The last segment the target can build needs a trailing derivative-context command, so
        # the horizon ends at the third retained sender time from the end.
        horizon = senders[-3] - senders[0]
        assert _span(record["scenario_id"]) < horizon, record["scenario_id"]


def test_v2_watchdog_expectations_are_not_attributable_to_buffer_exhaustion() -> None:
    for scenario_id in ("tci-holding-boundary", "tci-receive-timeout"):
        record = _records_by_id()[scenario_id]
        senders = _senders(scenario_id)
        assert len(senders) < V2_INTERPOLATION_BUFFER_COMMANDS, scenario_id
        assert _retained(record["expectation"]) == len(senders), scenario_id
        assert senders[-1] - senders[0] > _span(scenario_id), scenario_id


def test_v2_preflight_rejects_an_exhausted_interpolation_horizon() -> None:
    record = copy.deepcopy(_records_by_id()["tci-normal-completion"])
    record["scenario"]["commands"] = record["scenario"]["commands"][:5]
    record["expectation"]["input_results"] = ["accepted"] * 5
    with pytest.raises(CorpusError, match="interpolation horizon"):
        validate_interpolation_horizon(record["scenario"], record["expectation"])
    short = copy.deepcopy(record)
    short["scenario"]["commands"] = short["scenario"]["commands"][:4]
    short["expectation"]["input_results"] = ["accepted"] * 4
    with pytest.raises(CorpusError, match="interpolation horizon"):
        validate_interpolation_horizon(short["scenario"], short["expectation"])


def test_v2_preflight_rejects_a_rejected_command_extending_the_horizon() -> None:
    record = copy.deepcopy(_records_by_id()["tci-sender-minimum-boundary"])
    assert validate_interpolation_horizon(
        record["scenario"], record["expectation"]
    ) is None
    record["expectation"]["input_results"] = ["accepted"] * 5 + [
        "rejected_interval_too_small"
    ] * 4
    with pytest.raises(CorpusError, match="interpolation horizon"):
        validate_interpolation_horizon(record["scenario"], record["expectation"])
    starved = copy.deepcopy(_records_by_id()["tci-duplicate-sender-time"])
    starved["expectation"]["input_results"] = [
        "accepted",
        "rejected_duplicate_or_out_of_order",
        "accepted",
        "accepted",
        "rejected_duplicate_or_out_of_order",
        "rejected_duplicate_or_out_of_order",
    ]
    with pytest.raises(CorpusError, match="retained commands"):
        validate_expectation_reachability(starved["expectation"], 6)


def test_v2_preflight_rejects_a_watchdog_with_an_exhausted_sender_horizon() -> None:
    record = copy.deepcopy(_records_by_id()["tci-holding-boundary"])
    record["scenario"]["commands"] = record["scenario"]["commands"][:2]
    record["expectation"]["input_results"] = ["accepted"] * 2
    with pytest.raises(CorpusError, match="sender horizon"):
        validate_interpolation_horizon(record["scenario"], record["expectation"])
    timeout = copy.deepcopy(_records_by_id()["tci-receive-timeout"])
    timeout["scenario"]["commands"] = timeout["scenario"]["commands"][:5]
    timeout["expectation"]["input_results"] = ["accepted"] * 5
    with pytest.raises(CorpusError, match="sender horizon"):
        validate_interpolation_horizon(timeout["scenario"], timeout["expectation"])
    spacing = _configuration("minimum_message_interval_ns") + _configuration(
        "sender_interval_margin_ns"
    )
    filled = copy.deepcopy(_records_by_id()["tci-receive-timeout"])
    filled["scenario"]["commands"] = [
        copy.deepcopy(filled["scenario"]["commands"][0])
        for _ in range(V2_INTERPOLATION_BUFFER_COMMANDS)
    ]
    for index, command in enumerate(filled["scenario"]["commands"]):
        command["sender_time"]["ns"] = V2_SENDER_START_NS + index * spacing
    filled["expectation"]["input_results"] = ["accepted"] * (
        V2_INTERPOLATION_BUFFER_COMMANDS
    )
    with pytest.raises(CorpusError, match="retained commands"):
        validate_interpolation_horizon(filled["scenario"], filled["expectation"])


def test_v2_rejection_scenarios_resume_at_ordinary_spacing() -> None:
    default = 20_000_000
    for scenario_id in (
        "tci-sender-below-minimum",
        "tci-duplicate-sender-time",
        "tci-out-of-order-sender-time",
        "tci-position-out-of-range",
    ):
        senders = _senders(scenario_id)
        resumed = [
            right - left for left, right in itertools.pairwise(senders[2:])
        ]
        assert set(resumed) == {default}, scenario_id
        assert senders[2] - senders[0] == 2 * default, scenario_id


def test_v2_excessive_gap_scenario_has_no_repeated_gap_tail() -> None:
    senders = _senders("tci-excessive-sender-gap")
    assert len(senders) == 2
    maximum = _configuration("minimum_message_interval_ns") + _configuration(
        "sender_interval_margin_ns"
    )
    assert senders[1] - senders[0] == maximum + 1
    record = _records_by_id()["tci-excessive-sender-gap"]
    assert len(record["expectation"]["input_results"]) == 2


def test_v2_exact_minimum_expectation_stays_inclusive() -> None:
    record = _records_by_id()["tci-sender-minimum-boundary"]
    minimum = _configuration("minimum_message_interval_ns")
    assert len(_senders("tci-sender-minimum-boundary")) == V2_MINIMUM_BOUNDARY_COMMANDS
    assert record["expectation"]["input_results"] == [
        "accepted"
    ] * V2_MINIMUM_BOUNDARY_COMMANDS
    assert record["expectation"]["final_state"] == "running"
    assert record["expectation"]["fault_reason"] == "none"
    assert _span("tci-sender-minimum-boundary") == V2_BOUNDARY_CONTROLLER_SPAN_NS
    assert minimum == 10_000_000


def test_v2_text_declares_eleven_and_v1_text_is_unchanged() -> None:
    source = (ROOT / "src/adversarial_testing/tci/corpus.py").read_text()
    v2_section = source.split("# Corpus v2 (repaired baseline)", 1)[1]
    assert "eleven-case corpus v2" in v2_section
    assert "ten-case corpus v2" not in v2_section
    # The v1 builder keeps its stale "ten-case" wording byte-for-byte; v2 is corrected instead.
    assert (
        '"""Build the closed ten-case corpus from the frozen valid TASK-013 scenario."""'
        in source
    )
    guide = (ROOT / "docs/operations/TCI_ADAPTER_M3.md").read_text()
    assert "eleven" in guide


# ---------------------------------------------------------------------------
# Separately named candidate corpus manifest over the unchanged v2 catalog
# ---------------------------------------------------------------------------

CANDIDATE_MANIFEST_PATH = ROOT / "catalogs/tci" / CANDIDATE_MANIFEST_FILE_NAME


def test_candidate_manifest_is_a_separate_identity_over_the_unchanged_v2_catalog() -> None:
    catalog = _v2_catalog()
    manifest = build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    assert manifest["corpus_id"] == CANDIDATE_CORPUS_ID
    assert manifest["corpus_version"] == CANDIDATE_CORPUS_VERSION
    assert manifest["profile_digest"] == CANDIDATE_PROFILE_DIGEST
    assert manifest["contract_digest"] == CANDIDATE_CONTRACT_DIGEST
    assert manifest["corpus_digest"] == canonical_digest(catalog)
    assert manifest != build_manifest(catalog, CONTRACT_DIGEST)


def test_candidate_manifest_binds_the_unchanged_eleven_scenario_digests() -> None:
    catalog = _v2_catalog()
    published = build_manifest(catalog, CONTRACT_DIGEST)
    candidate = build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    assert len(candidate["scenario_digests"]) == V2_SCENARIO_COUNT
    assert candidate["scenario_digests"] == published["scenario_digests"]
    assert candidate["property_catalog_digest"] == published["property_catalog_digest"]
    assert all(
        entry["digest"] == canonical_digest(record)
        for entry, record in zip(
            candidate["scenario_digests"], catalog["scenarios"], strict=True
        )
    )


def test_committed_candidate_manifest_matches_the_builder_byte_for_byte() -> None:
    catalog = _v2_catalog()
    manifest = build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    assert _bytes(manifest) == CANDIDATE_MANIFEST_PATH.read_bytes()
    validate_manifest(manifest, catalog, lineage=CANDIDATE_MANIFEST_LINEAGE)


def test_candidate_manifest_lineage_selects_only_the_candidate_profile() -> None:
    catalog = _v2_catalog()
    manifest = build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    published_lineage = get_manifest_lineage("published")
    with pytest.raises(CorpusError, match="incompatible"):
        validate_manifest(manifest, catalog, lineage=published_lineage)
    published_manifest = build_manifest(catalog, CONTRACT_DIGEST)
    with pytest.raises(CorpusError, match="incompatible"):
        validate_manifest(published_manifest, catalog, lineage=CANDIDATE_MANIFEST_LINEAGE)
    mismatched = {
        **manifest,
        "profile_digest": canonical_digest({"published": True}),
    }
    with pytest.raises(CorpusError, match="profile digest"):
        validate_manifest(mismatched, catalog, lineage=CANDIDATE_MANIFEST_LINEAGE)


def test_candidate_lineage_refuses_a_catalog_it_is_not_bound_to() -> None:
    v1 = _catalog()
    with pytest.raises(CorpusError, match="incompatible corpus version"):
        build_manifest(
            v1, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
        )
    with pytest.raises(CorpusError, match="incompatible corpus version"):
        validate_manifest(
            build_manifest(
                _v2_catalog(), CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
            ),
            v1,
            lineage=CANDIDATE_MANIFEST_LINEAGE,
        )


def test_manifest_lineage_registry_is_closed() -> None:
    assert get_manifest_lineage("candidate") is CANDIDATE_MANIFEST_LINEAGE
    with pytest.raises(CorpusError, match="unknown manifest lineage key"):
        get_manifest_lineage("v3")


def test_candidate_manifest_rejects_a_tampered_binding() -> None:
    catalog = _v2_catalog()
    manifest = build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    for key, value in (
        ("profile_digest", canonical_digest({"other": 1})),
        ("corpus_digest", canonical_digest({"other": 2})),
        ("corpus_id", "tci-virtual-time-corpus-v2"),
    ):
        tampered = {**manifest, key: value}
        with pytest.raises(CorpusError):
            validate_manifest(tampered, catalog, lineage=CANDIDATE_MANIFEST_LINEAGE)


def test_published_v2_manifest_bytes_are_untouched_by_the_candidate_lineage() -> None:
    catalog, manifest = load_corpus_bytes(
        V2_CATALOG_PATH.read_bytes(), V2_MANIFEST_PATH.read_bytes()
    )
    assert catalog == _v2_catalog()
    assert manifest == build_manifest(catalog, CONTRACT_DIGEST)
    assert _bytes(manifest) == V2_MANIFEST_PATH.read_bytes()
    assert manifest["profile_digest"] != CANDIDATE_PROFILE_DIGEST
    assert manifest["corpus_id"] != CANDIDATE_CORPUS_ID


def test_each_lineage_pins_its_own_contract_digest() -> None:
    assert PINNED_PUBLISHED_CONTRACT_DIGEST == CONTRACT_DIGEST
    assert PINNED_CANDIDATE_CONTRACT_DIGEST == CANDIDATE_CONTRACT_DIGEST
    assert get_manifest_lineage("published").contract_digest == CONTRACT_DIGEST
    assert CANDIDATE_MANIFEST_LINEAGE.contract_digest == CANDIDATE_CONTRACT_DIGEST


@pytest.mark.parametrize("forged", ["0" * 64, "f" * 64, canonical_digest({"forged": 1})])
def test_candidate_manifest_rejects_a_forged_contract_digest(forged: str) -> None:
    catalog = _v2_catalog()
    with pytest.raises(CorpusError, match="pinned lineage contract digest"):
        build_manifest(catalog, forged, lineage=CANDIDATE_MANIFEST_LINEAGE)
    tampered = {
        **build_manifest(catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE),
        "contract_digest": forged,
    }
    with pytest.raises(CorpusError, match="pinned lineage contract digest"):
        validate_manifest(tampered, catalog, lineage=CANDIDATE_MANIFEST_LINEAGE)


@pytest.mark.parametrize("forged", ["0" * 64, "f" * 64, canonical_digest({"forged": 1})])
def test_published_manifest_rejects_a_forged_contract_digest(forged: str) -> None:
    catalog = _v2_catalog()
    with pytest.raises(CorpusError, match="pinned lineage contract digest"):
        build_manifest(catalog, forged)
    tampered = {
        **build_manifest(catalog, CONTRACT_DIGEST),
        "contract_digest": forged,
    }
    with pytest.raises(CorpusError, match="pinned lineage contract digest"):
        validate_manifest(tampered, catalog)


def test_a_lineage_cannot_adopt_the_other_lineage_contract_digest() -> None:
    catalog = _v2_catalog()
    with pytest.raises(CorpusError, match="pinned lineage contract digest"):
        build_manifest(catalog, CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE)
    with pytest.raises(CorpusError, match="pinned lineage contract digest"):
        build_manifest(catalog, CANDIDATE_CONTRACT_DIGEST)
    candidate = build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    published = build_manifest(catalog, CONTRACT_DIGEST)
    with pytest.raises(CorpusError, match="pinned lineage contract digest"):
        validate_manifest(
            {**candidate, "contract_digest": CONTRACT_DIGEST},
            catalog,
            lineage=CANDIDATE_MANIFEST_LINEAGE,
        )
    with pytest.raises(CorpusError, match="pinned lineage contract digest"):
        validate_manifest(
            {**published, "contract_digest": CANDIDATE_CONTRACT_DIGEST}, catalog
        )


def test_load_corpus_bytes_rejects_a_forged_candidate_contract_digest() -> None:
    catalog_bytes = V2_CATALOG_PATH.read_bytes()
    manifest = build_manifest(
        _v2_catalog(), CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    assert (
        load_corpus_bytes(
            catalog_bytes, _bytes(manifest), lineage=CANDIDATE_MANIFEST_LINEAGE
        )[1]
        == manifest
    )
    for forged in ("0" * 64, CONTRACT_DIGEST, canonical_digest({"forged": 1})):
        tampered = {**manifest, "contract_digest": forged}
        with pytest.raises(CorpusError, match="pinned lineage contract digest"):
            load_corpus_bytes(
                catalog_bytes, _bytes(tampered), lineage=CANDIDATE_MANIFEST_LINEAGE
            )


def test_load_corpus_bytes_rejects_a_forged_published_contract_digest() -> None:
    for catalog_path, manifest_path in (
        (V1_CATALOG_PATH, V1_MANIFEST_PATH),
        (V2_CATALOG_PATH, V2_MANIFEST_PATH),
    ):
        manifest = json.loads(manifest_path.read_text())
        assert manifest["contract_digest"] == CONTRACT_DIGEST
        for forged in ("0" * 64, CANDIDATE_CONTRACT_DIGEST, canonical_digest({"forged": 2})):
            tampered = {**manifest, "contract_digest": forged}
            with pytest.raises(CorpusError, match="pinned lineage contract digest"):
                load_corpus_bytes(catalog_path.read_bytes(), _bytes(tampered))


def test_committed_candidate_manifest_carries_the_pinned_contract_digest() -> None:
    manifest = json.loads(CANDIDATE_MANIFEST_PATH.read_text())
    assert manifest["contract_digest"] == CANDIDATE_CONTRACT_DIGEST
    assert (
        load_corpus_bytes(
            V2_CATALOG_PATH.read_bytes(),
            CANDIDATE_MANIFEST_PATH.read_bytes(),
            lineage=CANDIDATE_MANIFEST_LINEAGE,
        )[1]
        == manifest
    )


# ---------------------------------------------------------------------------
# Caller-constructed ManifestLineage values are forgeries
# ---------------------------------------------------------------------------

LINEAGE_FIELD_NAMES: tuple[str, ...] = tuple(PUBLISHED_MANIFEST_LINEAGE._fields)


def _forged_lineage(base: ManifestLineage, **overrides: Any) -> ManifestLineage:
    return base._replace(**overrides)


@pytest.mark.parametrize("field_name", LINEAGE_FIELD_NAMES)
def test_build_manifest_rejects_a_lineage_with_one_forged_field(
    field_name: str,
) -> None:
    catalog = _v2_catalog()
    for base, contract in (
        (PUBLISHED_MANIFEST_LINEAGE, CONTRACT_DIGEST),
        (CANDIDATE_MANIFEST_LINEAGE, CANDIDATE_CONTRACT_DIGEST),
    ):
        registered = get_manifest_lineage(base.key)
        assert base is registered
        other = get_manifest_lineage(
            "published" if base.key == "candidate" else "candidate"
        )
        if field_name == "contract_digest":
            forged_value = canonical_digest({"forged": 1})
        elif field_name == "profile_digest":
            forged_value = (
                PROFILE_DIGEST
                if base.profile_digest == CANDIDATE_PROFILE_DIGEST
                else CANDIDATE_PROFILE_DIGEST
            )
        elif field_name == "key":
            forged_value = other.key
        elif field_name == "corpus_id":
            forged_value = canonical_digest({"forged": 2})
        elif field_name == "corpus_version":
            forged_value = "9.9"
        else:
            assert field_name == "base_corpus_key"
            forged_value = "v1" if base.base_corpus_key is None else None
        forged = _forged_lineage(base, **{field_name: forged_value})
        assert forged != registered
        with pytest.raises(CorpusError, match="does not match the registered lineage"):
            build_manifest(catalog, contract, lineage=forged)


def test_build_manifest_rejects_a_lineage_reusing_the_other_lineage_digest_pair() -> None:
    catalog = _v2_catalog()
    swapped = _forged_lineage(
        CANDIDATE_MANIFEST_LINEAGE,
        profile_digest=PROFILE_DIGEST,
        contract_digest=CONTRACT_DIGEST,
    )
    with pytest.raises(CorpusError, match="does not match the registered lineage"):
        build_manifest(catalog, CONTRACT_DIGEST, lineage=swapped)
    borrowed = _forged_lineage(
        PUBLISHED_MANIFEST_LINEAGE,
        profile_digest=CANDIDATE_PROFILE_DIGEST,
        contract_digest=CANDIDATE_CONTRACT_DIGEST,
    )
    with pytest.raises(CorpusError, match="does not match the registered lineage"):
        build_manifest(catalog, CANDIDATE_CONTRACT_DIGEST, lineage=borrowed)


def test_build_manifest_rejects_an_unregistered_lineage_key() -> None:
    catalog = _v2_catalog()
    for key in ("v3", "candidate ", "CANDIDATE", "", "published-v2"):
        forged = ManifestLineage(
            key=key,
            corpus_id=CANDIDATE_CORPUS_ID,
            corpus_version=CANDIDATE_CORPUS_VERSION,
            profile_digest=CANDIDATE_PROFILE_DIGEST,
            contract_digest=CANDIDATE_CONTRACT_DIGEST,
            base_corpus_key="v2",
        )
        with pytest.raises(CorpusError, match="unknown manifest lineage key"):
            build_manifest(catalog, CANDIDATE_CONTRACT_DIGEST, lineage=forged)


def test_build_manifest_rejects_a_lineage_naming_an_arbitrary_corpus_identity() -> None:
    catalog = _v2_catalog()
    forged = _forged_lineage(
        CANDIDATE_MANIFEST_LINEAGE,
        corpus_id="tci-virtual-time-corpus-v2",
        corpus_version=CANDIDATE_CORPUS_VERSION,
    )
    with pytest.raises(CorpusError, match="does not match the registered lineage"):
        build_manifest(catalog, CANDIDATE_CONTRACT_DIGEST, lineage=forged)
    # A lineage that mirrors the published identity but keeps the candidate bindings is also a
    # forgery: it would let a caller emit the published corpus id under the candidate profile.
    mirror = _forged_lineage(
        CANDIDATE_MANIFEST_LINEAGE,
        corpus_id=None,
        corpus_version=None,
    )
    with pytest.raises(CorpusError, match="does not match the registered lineage"):
        build_manifest(catalog, CANDIDATE_CONTRACT_DIGEST, lineage=mirror)


def test_build_manifest_rejects_a_non_lineage_object() -> None:
    catalog = _v2_catalog()
    for impostor in (
        ("published", None, None, PROFILE_DIGEST, CONTRACT_DIGEST, None),
        {"key": "candidate"},
        "candidate",
        None,
    ):
        with pytest.raises(CorpusError, match="must be a registered lineage"):
            build_manifest(
                catalog, CANDIDATE_CONTRACT_DIGEST, lineage=impostor  # type: ignore[arg-type]
            )


def test_the_registered_lineages_are_the_only_accepted_lineage_objects() -> None:
    catalog = _v2_catalog()
    assert build_manifest(catalog, CONTRACT_DIGEST) == build_manifest(
        catalog, CONTRACT_DIGEST, lineage=PUBLISHED_MANIFEST_LINEAGE
    )
    assert build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )["corpus_id"] == CANDIDATE_CORPUS_ID
    assert set(MANIFEST_LINEAGES) == {"published", "candidate"}
    assert LINEAGE_FIELD_NAMES == (
        "key",
        "corpus_id",
        "corpus_version",
        "profile_digest",
        "contract_digest",
        "base_corpus_key",
    )


@pytest.mark.parametrize("field_name", LINEAGE_FIELD_NAMES)
def test_validate_manifest_rejects_a_lineage_with_one_forged_field(
    field_name: str,
) -> None:
    catalog = _v2_catalog()
    candidate = build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    published = build_manifest(catalog, CONTRACT_DIGEST)
    if field_name == "key":
        # Adopting the other lineage's registered key while keeping the candidate bindings is the
        # adoption forgery; an unregistered key is covered separately.
        overrides: dict[str, Any] = {"key": "published"}
    else:
        overrides = {field_name: canonical_digest({"forged": field_name})}
    forged = _forged_lineage(CANDIDATE_MANIFEST_LINEAGE, **overrides)
    with pytest.raises(CorpusError, match="does not match the registered lineage"):
        validate_manifest(candidate, catalog, lineage=forged)
    with pytest.raises(CorpusError, match="does not match the registered lineage"):
        validate_manifest(published, catalog, lineage=forged)


def test_validate_manifest_rejects_an_unregistered_lineage_key() -> None:
    catalog = _v2_catalog()
    candidate = build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    forged = _forged_lineage(CANDIDATE_MANIFEST_LINEAGE, key="candidate-v1.0.1")
    with pytest.raises(CorpusError, match="unknown manifest lineage key"):
        validate_manifest(candidate, catalog, lineage=forged)


def test_validate_manifest_rejects_a_forgery_that_would_rebind_the_candidate_manifest() -> None:
    # The point of the finding: a caller-built lineage must not be able to make the candidate
    # manifest validate as published, or the other way round.
    catalog = _v2_catalog()
    candidate = build_manifest(
        catalog, CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    published = build_manifest(catalog, CONTRACT_DIGEST)
    as_published = _forged_lineage(
        CANDIDATE_MANIFEST_LINEAGE,
        key="published",
        corpus_id=None,
        corpus_version=None,
        profile_digest=PROFILE_DIGEST,
        contract_digest=CONTRACT_DIGEST,
        base_corpus_key=None,
    )
    assert tuple(as_published) == tuple(PUBLISHED_MANIFEST_LINEAGE)
    assert as_published.key == PUBLISHED_MANIFEST_LINEAGE.key
    # Identical to the registered published lineage, so it is accepted, and it still cannot
    # validate the candidate manifest.
    with pytest.raises(CorpusError, match="identity is incompatible"):
        validate_manifest(candidate, catalog, lineage=as_published)
    as_candidate = _forged_lineage(
        PUBLISHED_MANIFEST_LINEAGE,
        key="candidate",
        corpus_id=CANDIDATE_CORPUS_ID,
        corpus_version=CANDIDATE_CORPUS_VERSION,
        profile_digest=CANDIDATE_PROFILE_DIGEST,
        contract_digest=CANDIDATE_CONTRACT_DIGEST,
        base_corpus_key="v2",
    )
    assert tuple(as_candidate) == tuple(CANDIDATE_MANIFEST_LINEAGE)
    with pytest.raises(CorpusError, match="identity is incompatible"):
        validate_manifest(published, catalog, lineage=as_candidate)
    # Any near miss on either clone is a forgery the guard rejects outright.
    with pytest.raises(CorpusError, match="does not match the registered lineage"):
        validate_manifest(
            candidate, catalog, lineage=_forged_lineage(as_published, base_corpus_key="v2")
        )
    with pytest.raises(CorpusError, match="does not match the registered lineage"):
        validate_manifest(
            published,
            catalog,
            lineage=_forged_lineage(as_candidate, profile_digest=PROFILE_DIGEST),
        )


def test_load_corpus_bytes_rejects_a_forged_lineage_before_reading_bytes() -> None:
    catalog_bytes = V2_CATALOG_PATH.read_bytes()
    manifest = build_manifest(
        _v2_catalog(), CANDIDATE_CONTRACT_DIGEST, lineage=CANDIDATE_MANIFEST_LINEAGE
    )
    manifest_bytes = _bytes(manifest)
    forged = _forged_lineage(
        CANDIDATE_MANIFEST_LINEAGE, profile_digest=canonical_digest({"other": 1})
    )
    with pytest.raises(CorpusError, match="does not match the registered lineage"):
        load_corpus_bytes(catalog_bytes, manifest_bytes, lineage=forged)
    # A malformed catalog must not be reachable through an unregistered lineage either.
    with pytest.raises(CorpusError, match="unknown manifest lineage key"):
        load_corpus_bytes(b"{", manifest_bytes, lineage=_forged_lineage(forged, key="v3"))


def test_load_corpus_bytes_still_accepts_both_registered_lineages() -> None:
    _, candidate = load_corpus_bytes(
        V2_CATALOG_PATH.read_bytes(),
        CANDIDATE_MANIFEST_PATH.read_bytes(),
        lineage=CANDIDATE_MANIFEST_LINEAGE,
    )
    assert candidate["profile_digest"] == CANDIDATE_PROFILE_DIGEST
    assert candidate["property_catalog_digest"] == PROPERTY_CATALOG_DIGEST
    _, published = load_corpus_bytes(
        V2_CATALOG_PATH.read_bytes(),
        V2_MANIFEST_PATH.read_bytes(),
        lineage=PUBLISHED_MANIFEST_LINEAGE,
    )
    assert published["profile_digest"] == PROFILE_DIGEST
