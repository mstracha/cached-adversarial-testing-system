"""Focused tests for the deterministic registered TCI admission boundary."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from adversarial_testing.adapters.tci.contract import (
    CANDIDATE_PROFILE,
    RequestRejected,
    validate_request_bytes,
)
from adversarial_testing.campaign.models import canonical_bytes, canonical_digest
from adversarial_testing.tci import planning
from adversarial_testing.tci.corpus import CANDIDATE_MANIFEST_LINEAGE, load_corpus_bytes
from adversarial_testing.tci.planning import (
    ADMISSION_VERSION,
    AdmissionRejectionCode,
    TCIAdmissionRecord,
    TCIAdmissionStore,
    TCIPlanningContext,
    TCIScenarioSelection,
    admit_registered_scenario,
    admit_registered_selection,
)

ROOT = Path(__file__).parents[2]
CATALOG = ROOT / "catalogs/tci/virtual-time-corpus.v2.json"
MANIFEST = ROOT / "catalogs/tci/virtual-time-corpus.v2.v1.0.1-candidate.manifest.json"
CANDIDATE_REQUEST = ROOT / "tests/fixtures/tci/valid-request-v1.0.1-candidate.json"
PUBLISHED_REQUEST = ROOT / "tests/fixtures/tci/valid-request.json"


def digest(label: str) -> str:
    return canonical_digest({"label": label})


def selection(**changes: Any) -> TCIScenarioSelection:
    values: dict[str, Any] = {
        "version": ADMISSION_VERSION,
        "proposal_digest": digest("proposal"),
        "scenario_id": "tci-normal-completion",
        "property_id": "tci.normal_completion",
    }
    values.update(changes)
    return TCIScenarioSelection(**values)


def context(**changes: Any) -> TCIPlanningContext:
    values: dict[str, Any] = {
        "catalog_bytes": CATALOG.read_bytes(),
        "manifest_bytes": MANIFEST.read_bytes(),
        "request_template": validate_request_bytes(CANDIDATE_REQUEST.read_bytes()),
        "program_version": "tci-designer-v1",
        "program_digest": digest("program"),
        "prompt_digest": digest("prompt"),
        "budget_digest": digest("budget"),
        "seed": 17,
    }
    values.update(changes)
    return TCIPlanningContext(**values)


def admit(tmp_path: Path, **selection_changes: Any):
    return admit_registered_scenario(
        selection(**selection_changes),
        context(),
        TCIAdmissionStore(tmp_path / "admissions"),
    )


def test_closed_selection_round_trip_and_mapping_order() -> None:
    first = selection().to_canonical()
    permuted = {key: first[key] for key in reversed(tuple(first))}
    assert TCIScenarioSelection.from_mapping(first) == selection()
    assert TCIScenarioSelection.from_mapping(permuted) == selection()
    assert canonical_bytes(first) == canonical_bytes(permuted)
    assert TCIScenarioSelection.from_bytes(canonical_bytes(permuted)) == selection()


def test_selection_bytes_reject_duplicate_members_and_oversize() -> None:
    duplicate = (
        b'{"version":"1.0","version":"1.0","proposal_digest":"'
        + digest("proposal").encode("ascii")
        + b'","scenario_id":"tci-normal-completion","property_id":"tci.normal_completion"}'
    )
    with pytest.raises(ValueError, match="strict JSON"):
        TCIScenarioSelection.from_bytes(duplicate)
    with pytest.raises(ValueError, match="byte budget"):
        TCIScenarioSelection.from_bytes(b"{" + b" " * 4096 + b"}")


def test_untrusted_selection_entrypoint_returns_only_stable_rejection(tmp_path: Path) -> None:
    store = TCIAdmissionStore(tmp_path / "admissions")
    malformed = admit_registered_selection(b'{"version":"1.0","version":"1.0"}', context(), store)
    hostile = admit_registered_selection(
        {**selection().to_canonical(), "request": {"target_id": "substitute"}},
        context(),
        store,
    )
    assert malformed.rejection_code is AdmissionRejectionCode.SELECTION_INVALID
    assert hostile.rejection_code is AdmissionRejectionCode.SELECTION_INVALID


@pytest.mark.parametrize(
    "member",
    [
        "scenarios",
        "properties",
        "mutation",
        "request",
        "target",
        "executable",
        "build",
        "schema",
        "adapter",
        "process",
        "evidence",
        "oracle",
        "finding",
        "credential",
        "path",
        "host",
        "tool",
        "executor",
        "acceptance",
    ],
)
def test_selection_rejects_every_authority_bearing_member(member: str) -> None:
    value = selection().to_canonical()
    value[member] = "forbidden"
    with pytest.raises(ValueError, match="closed contract"):
        TCIScenarioSelection.from_mapping(value)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", "2.0"),
        ("proposal_digest", "not-a-digest"),
        ("scenario_id", ["one", "two"]),
        ("property_id", ["one", "two"]),
        ("scenario_id", "x" * 129),
        ("property_id", "../escape"),
    ],
)
def test_selection_rejects_unsafe_or_ambiguous_values(field: str, value: object) -> None:
    mapping = selection().to_canonical()
    mapping[field] = value  # type: ignore[assignment]
    with pytest.raises((TypeError, ValueError)):
        TCIScenarioSelection.from_mapping(mapping)


def test_admission_uses_registered_candidate_lineage_and_unchanged_scenario(
    tmp_path: Path,
) -> None:
    decision = admit(tmp_path)
    assert decision.admitted
    assert decision.record is not None
    record = decision.record
    catalog, manifest = load_corpus_bytes(
        CATALOG.read_bytes(),
        MANIFEST.read_bytes(),
        lineage=CANDIDATE_MANIFEST_LINEAGE,
    )
    registered = next(
        item for item in catalog["scenarios"] if item["scenario_id"] == "tci-normal-completion"
    )
    assert canonical_bytes(record.request.data["scenario"]) == canonical_bytes(
        registered["scenario"]
    )
    assert record.scenario_record_digest == canonical_digest(registered)
    assert record.catalog_digest == canonical_digest(catalog)
    assert record.manifest_digest == canonical_digest(manifest)
    assert record.corpus_id == manifest["corpus_id"]
    assert record.profile_id == CANDIDATE_PROFILE.profile_id
    assert record.profile_digest == CANDIDATE_PROFILE.profile_digest
    assert record.request_schema_digest == CANDIDATE_PROFILE.schemas.request_digest


def test_admitted_record_binds_all_planning_and_attack_case_identities(tmp_path: Path) -> None:
    record = admit(tmp_path).record
    assert record is not None
    assert record.selection.proposal_digest == digest("proposal")
    assert record.selection.property_id == "tci.normal_completion"
    assert record.program_version == "tci-designer-v1"
    assert record.program_digest == digest("program")
    assert record.prompt_digest == digest("prompt")
    assert record.budget_digest == digest("budget")
    assert record.seed == 17
    assert record.attack_case.case_id == record.selection.scenario_id
    assert record.attack_case.profile_ref == CANDIDATE_PROFILE.profile_id
    assert record.attack_case.seed == record.seed
    assert set(record.attack_case.payload_map()) == {"tci_request"}
    assert canonical_bytes(record.attack_case.payload_map()["tci_request"]) == record.request.canonical
    assert record.attack_case.digest == record.to_canonical()["attack_case_digest"]
    assert record.request.digest == record.to_canonical()["request_digest"]


def test_admission_is_byte_identical_and_create_only_idempotent(tmp_path: Path) -> None:
    store = TCIAdmissionStore(tmp_path / "admissions")
    first = admit_registered_scenario(selection(), context(), store)
    second = admit_registered_scenario(selection(), context(), store)
    assert first.to_canonical() == second.to_canonical()
    assert first.record is not None and second.record is not None
    assert canonical_bytes(first.record.to_canonical()) == canonical_bytes(
        second.record.to_canonical()
    )
    assert list((tmp_path / "admissions").iterdir()) == [
        tmp_path / "admissions" / f"{first.record.digest}.json"
    ]


def test_record_canonical_round_trip(tmp_path: Path) -> None:
    record = admit(tmp_path).record
    assert record is not None
    rebuilt = TCIAdmissionRecord.from_mapping(record.to_canonical())
    assert rebuilt == record
    assert rebuilt.digest == record.digest


def test_store_load_rejects_tamper_and_noncanonical_bytes(tmp_path: Path) -> None:
    store = TCIAdmissionStore(tmp_path / "admissions")
    record = admit_registered_scenario(selection(), context(), store).record
    assert record is not None
    path = tmp_path / "admissions" / f"{record.digest}.json"
    path.write_bytes(canonical_bytes(record.to_canonical()) + b"\n")
    with pytest.raises(ValueError):
        store.load(record.digest)


def test_conflicting_bytes_are_never_overwritten(tmp_path: Path) -> None:
    store = TCIAdmissionStore(tmp_path / "admissions")
    record = admit_registered_scenario(selection(), context(), store).record
    assert record is not None
    path = tmp_path / "admissions" / f"{record.digest}.json"
    path.write_bytes(b"{}")
    decision = admit_registered_scenario(selection(), context(), store)
    assert decision.rejection_code is AdmissionRejectionCode.RETENTION_CONFLICT
    assert path.read_bytes() == b"{}"


def test_oversized_existing_record_is_rejected_before_decoding(tmp_path: Path) -> None:
    store = TCIAdmissionStore(tmp_path / "admissions")
    record = admit_registered_scenario(selection(), context(), store).record
    assert record is not None
    path = tmp_path / "admissions" / f"{record.digest}.json"
    path.write_bytes(b"x" * (planning.MAX_ADMISSION_BYTES + 1))
    with pytest.raises(ValueError, match="byte length"):
        store.load(record.digest)
    decision = admit_registered_scenario(selection(), context(), store)
    assert decision.rejection_code is AdmissionRejectionCode.RETENTION_CONFLICT


def test_store_is_digest_confined_and_rejects_invalid_addresses(tmp_path: Path) -> None:
    store = TCIAdmissionStore(tmp_path / "admissions")
    for value in ("../escape", "0" * 63, "g" * 64):
        with pytest.raises((TypeError, ValueError)):
            store.load(value)
    assert not (tmp_path / "escape.json").exists()


def test_store_rejects_a_symlinked_root_when_supported(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"host cannot create symlink fixture: {exc}")
    with pytest.raises(ValueError, match="symlink"):
        TCIAdmissionStore(link)


def test_store_rejects_a_digest_named_leaf_symlink_when_supported(tmp_path: Path) -> None:
    store = TCIAdmissionStore(tmp_path / "admissions")
    record = admit_registered_scenario(selection(), context(), store).record
    assert record is not None
    path = tmp_path / "admissions" / f"{record.digest}.json"
    path.unlink()
    target = tmp_path / "admissions" / "other.json"
    target.write_bytes(canonical_bytes(record.to_canonical()))
    try:
        path.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"host cannot create symlink fixture: {exc}")
    decision = admit_registered_scenario(selection(), context(), store)
    assert decision.rejection_code is AdmissionRejectionCode.RETENTION_CONFLICT
    assert target.read_bytes() == canonical_bytes(record.to_canonical())


def test_record_constructor_rejects_cross_field_forgery(tmp_path: Path) -> None:
    record = admit(tmp_path).record
    assert record is not None
    with pytest.raises(ValueError, match="admission identity mismatch"):
        replace(record, corpus_id="tci-forged-corpus")
    with pytest.raises(ValueError, match="admission identity mismatch"):
        replace(record, catalog_digest=digest("forged catalog"))
    with pytest.raises(ValueError, match="admission identity mismatch"):
        replace(record, manifest_digest=digest("forged manifest"))
    with pytest.raises(ValueError, match="admission identity mismatch"):
        replace(
            record,
            selection=replace(record.selection, scenario_id="tci-sender-minimum-boundary"),
        )
    scenario_record = record.to_canonical()["scenario_record"]
    scenario_record["properties"] = ["tci.position_range"]
    with pytest.raises(ValueError, match="admission identity mismatch"):
        replace(record, scenario_record_canonical=canonical_bytes(scenario_record))
    scenario_record = record.to_canonical()["scenario_record"]
    scenario_record["expectation"]["final_state"] = "holding"
    forged_scenario_digest = canonical_digest(scenario_record)
    with pytest.raises(ValueError, match="admission identity mismatch"):
        replace(
            record,
            scenario_record_digest=forged_scenario_digest,
            scenario_record_canonical=canonical_bytes(scenario_record),
        )
    forged_case = replace(
        record.attack_case,
        payload=(
            ("property_id", record.selection.property_id),
            ("tci_request", record.to_canonical()["request"]),
        ),
        digest="",
    )
    with pytest.raises(ValueError, match="attack case identity mismatch"):
        replace(record, attack_case=forged_case)


def test_every_registered_scenario_property_pair_is_admissible(tmp_path: Path) -> None:
    catalog, _ = load_corpus_bytes(
        CATALOG.read_bytes(),
        MANIFEST.read_bytes(),
        lineage=CANDIDATE_MANIFEST_LINEAGE,
    )
    for record in catalog["scenarios"]:
        for property_id in record["properties"]:
            decision = admit_registered_scenario(
                selection(scenario_id=record["scenario_id"], property_id=property_id),
                context(),
                TCIAdmissionStore(tmp_path / record["scenario_id"] / property_id),
            )
            assert decision.admitted, (record["scenario_id"], property_id)


def test_modified_catalog_or_manifest_fails_with_one_stable_code(tmp_path: Path) -> None:
    for field in ("catalog_bytes", "manifest_bytes"):
        values = {field: getattr(context(), field) + b" "}
        decision = admit_registered_scenario(
            selection(), context(**values), TCIAdmissionStore(tmp_path / field)
        )
        assert decision.rejection_code is AdmissionRejectionCode.REGISTERED_CORPUS_INVALID
        assert decision.to_canonical()["record_digest"] is None


def test_unknown_scenario_and_property_mismatch_fail_closed(tmp_path: Path) -> None:
    unknown = admit(tmp_path / "unknown", scenario_id="tci-unknown")
    mismatch = admit(tmp_path / "mismatch", property_id="tci.position_range")
    assert unknown.rejection_code is AdmissionRejectionCode.SCENARIO_NOT_REGISTERED
    assert mismatch.rejection_code is AdmissionRejectionCode.PROPERTY_NOT_ATTACHED


def test_cross_profile_template_is_rejected_before_admission(tmp_path: Path) -> None:
    published = validate_request_bytes(PUBLISHED_REQUEST.read_bytes())
    decision = admit_registered_scenario(
        selection(),
        context(request_template=published),
        TCIAdmissionStore(tmp_path / "admissions"),
    )
    assert decision.rejection_code is AdmissionRejectionCode.CANDIDATE_PROFILE_MISMATCH


def test_contract_rejection_is_reduced_to_a_stable_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def reject(_: bytes):
        raise RequestRejected("sensitive internal detail")

    monkeypatch.setattr(planning, "validate_request_bytes", reject)
    decision = admit(tmp_path)
    assert decision.rejection_code is AdmissionRejectionCode.REQUEST_REJECTED
    assert "sensitive" not in json.dumps(decision.to_canonical())


def test_retention_failure_is_reduced_to_a_stable_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = TCIAdmissionStore(tmp_path / "admissions")

    def fail(_: TCIAdmissionRecord) -> None:
        raise OSError("host path detail")

    monkeypatch.setattr(store, "retain", fail)
    decision = admit_registered_scenario(selection(), context(), store)
    assert decision.rejection_code is AdmissionRejectionCode.RETENTION_FAILED
    assert "host path" not in json.dumps(decision.to_canonical())


def test_public_module_has_no_execution_or_authority_imports() -> None:
    source = (ROOT / "src/adversarial_testing/tci/planning.py").read_text(encoding="utf-8")
    forbidden = (
        "evaluate_oracle",
        "validate_result",
        "subprocess",
        "adversarial_testing.evidence",
        "adversarial_testing.orchestration",
        "adversarial_testing.model.local_provider",
        "adversarial_testing.adapters.tci.target",
    )
    for name in forbidden:
        assert name not in source


def test_invalid_boundary_types_return_closed_decisions(tmp_path: Path) -> None:
    store = TCIAdmissionStore(tmp_path / "admissions")
    selection_failure = admit_registered_scenario("invalid", context(), store)  # type: ignore[arg-type]
    context_failure = admit_registered_scenario(selection(), "invalid", store)  # type: ignore[arg-type]
    assert selection_failure.rejection_code is AdmissionRejectionCode.SELECTION_INVALID
    assert context_failure.rejection_code is AdmissionRejectionCode.PLANNING_CONTEXT_INVALID
