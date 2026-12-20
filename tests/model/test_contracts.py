from __future__ import annotations

import copy
import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

import adversarial_testing.model as model_api
from adversarial_testing.campaign.models import AttackCase, canonical_bytes
from adversarial_testing.model.contracts import (
    MODEL_CONTRACT_VERSION,
    CachePolicy,
    CritiqueVerdict,
    FindingCritique,
    InvocationStatus,
    ModelInvocationRecord,
    ScenarioProposal,
    SecurityScope,
)

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "schemas" / "model"
FIXTURES = ROOT / "tests" / "fixtures" / "model"
SCHEMA_FIXTURES = {
    "scenario-proposal.schema.json": "valid-proposal.json",
    "finding-critique.schema.json": "valid-critique.json",
    "model-invocation.schema.json": "valid-invocation.json",
}


def _json(path: Path) -> dict[str, object]:
    value = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


@pytest.mark.parametrize("schema_name,fixture_name", SCHEMA_FIXTURES.items())
def test_schemas_are_draft_2020_12_and_accept_fixtures(
    schema_name: str, fixture_name: str
) -> None:
    schema = _json(SCHEMAS / schema_name)
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(_json(FIXTURES / fixture_name))


@pytest.mark.parametrize("schema_name,fixture_name", SCHEMA_FIXTURES.items())
def test_every_schema_rejects_unknown_and_missing_members(
    schema_name: str, fixture_name: str
) -> None:
    validator = Draft202012Validator(_json(SCHEMAS / schema_name))
    fixture = _json(FIXTURES / fixture_name)
    unknown = copy.deepcopy(fixture)
    unknown["unexpected"] = True
    missing = copy.deepcopy(fixture)
    del missing[next(iter(validator.schema["required"]))]
    assert list(validator.iter_errors(unknown))
    assert list(validator.iter_errors(missing))


def test_proposal_schema_closes_nested_attack_case_and_bounds_values() -> None:
    validator = Draft202012Validator(_json(SCHEMAS / "scenario-proposal.schema.json"))
    fixture = _json(FIXTURES / "valid-proposal.json")
    nested = copy.deepcopy(fixture)
    assert isinstance(nested["candidate_case"], dict)
    nested["candidate_case"]["unexpected"] = True
    oversized = copy.deepcopy(fixture)
    oversized["property_refs"] = [f"p-{index}" for index in range(65)]
    bool_seed = copy.deepcopy(fixture)
    assert isinstance(bool_seed["candidate_case"], dict)
    bool_seed["candidate_case"]["seed"] = True
    infinite = copy.deepcopy(fixture)
    infinite["expected_information_gain"] = float("inf")
    for invalid in (nested, oversized, bool_seed, infinite):
        assert list(validator.iter_errors(invalid))


def test_critique_schema_uses_advisory_vocabulary_and_lowercase_digests() -> None:
    validator = Draft202012Validator(_json(SCHEMAS / "finding-critique.schema.json"))
    fixture = _json(FIXTURES / "valid-critique.json")
    for verdict in ("confirmed", "rejected", "ambiguous"):
        candidate = copy.deepcopy(fixture)
        candidate["verdict"] = verdict
        validator.validate(candidate)
    for invalid_verdict in ("pass", "violation", "accepted"):
        candidate = copy.deepcopy(fixture)
        candidate["verdict"] = invalid_verdict
        assert list(validator.iter_errors(candidate))
    uppercase = copy.deepcopy(fixture)
    uppercase["evidence_digests"] = ["A" * 64]
    assert list(validator.iter_errors(uppercase))


def test_invocation_schema_enforces_terminal_coherence_and_integer_types() -> None:
    validator = Draft202012Validator(_json(SCHEMAS / "model-invocation.schema.json"))
    fixture = _json(FIXTURES / "valid-invocation.json")
    missing_output = copy.deepcopy(fixture)
    missing_output["output_digest"] = None
    failed_with_output = copy.deepcopy(fixture)
    failed_with_output.update(status="provider_failure", error_code="provider_failure")
    bool_tokens = copy.deepcopy(fixture)
    bool_tokens["input_tokens"] = True
    for invalid in (missing_output, failed_with_output, bool_tokens):
        assert list(validator.iter_errors(invalid))


def _proposal(payload: object | None = None) -> ScenarioProposal:
    return ScenarioProposal(
        version=MODEL_CONTRACT_VERSION,
        proposal_id="proposal-001",
        hypothesis="A bounded hypothesis.",
        property_refs=("property-001",),
        candidate_case=AttackCase(
            "case-001", "profile-001", {"nested": [1, 2]} if payload is None else payload
        ),
        assumptions_challenged=("Ordering is stable.",),
        expected_information_gain=0.5,
        provenance="fixture",
    )


def test_proposal_is_deeply_immutable_and_returns_detached_canonical_data() -> None:
    payload = {"nested": [1, 2]}
    proposal = _proposal(payload)
    before = canonical_bytes(proposal)
    payload["nested"].append(3)
    canonical = proposal.to_canonical()
    assert isinstance(canonical["candidate_case"], dict)
    canonical["candidate_case"]["payload"][0][1].append(4)
    assert canonical_bytes(proposal) == before
    with pytest.raises(FrozenInstanceError):
        proposal.hypothesis = "changed"  # type: ignore[misc]


@pytest.mark.parametrize("gain", [float("nan"), float("inf"), -0.1, 1.1, True])
def test_proposal_rejects_invalid_information_gain(gain: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        ScenarioProposal(
            MODEL_CONTRACT_VERSION,
            "proposal-001",
            "hypothesis",
            ("property-001",),
            AttackCase("case-001", "profile-001"),
            (),
            gain,  # type: ignore[arg-type]
            "fixture",
        )


def test_critique_and_invocation_values_match_frozen_vocabulary() -> None:
    critique = FindingCritique(
        MODEL_CONTRACT_VERSION,
        "critique-001",
        "finding-001",
        ("a" * 64,),
        CritiqueVerdict.AMBIGUOUS,
        "More evidence is required.",
        ("ordered-replay",),
        "fixture",
    )
    assert critique.to_canonical()["verdict"] == "ambiguous"
    invocation = ModelInvocationRecord(
        MODEL_CONTRACT_VERSION,
        "invocation-001",
        "fake-local",
        "fake-model",
        "b" * 64,
        "program-v1",
        "c" * 64,
        "scenario-proposal-v1",
        7,
        SecurityScope.LOCAL_ONLY,
        CachePolicy.DISABLED,
        10,
        20,
        1,
        InvocationStatus.COMPLETED,
        "d" * 64,
        None,
    )
    assert invocation.succeeded
    assert set(invocation.to_canonical()) == set(
        _json(FIXTURES / "valid-invocation.json")
    )


def test_invocation_failure_cannot_be_encoded_as_success() -> None:
    with pytest.raises(ValueError):
        ModelInvocationRecord(
            MODEL_CONTRACT_VERSION,
            "invocation-001",
            "fake-local",
            "fake-model",
            "b" * 64,
            "program-v1",
            "c" * 64,
            "scenario-proposal-v1",
            None,
            SecurityScope.LOCAL_ONLY,
            CachePolicy.DISABLED,
            0,
            0,
            0,
            InvocationStatus.PROVIDER_FAILURE,
            "d" * 64,
            None,
        )


def test_public_api_exposes_no_execution_or_acceptance_authority() -> None:
    forbidden = {
        "OracleResult",
        "CampaignResult",
        "accept_finding",
        "execute",
        "select_executor",
        "LangGraph",
        "DSPy",
        "SemanticCache",
    }
    assert forbidden.isdisjoint(model_api.__all__)
