"""Bounded failure, budget, interruption, and hostile-output regressions for M2."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from adversarial_testing.campaign import AttackCase
from adversarial_testing.model import (
    MODEL_CONTRACT_VERSION,
    FakeProvider,
    InvocationStatus,
    ModelRequest,
    ScenarioProposal,
)
from adversarial_testing.model.local_provider import (
    LocalProviderAdapter,
    LocalProviderConfig,
)
from adversarial_testing.model.programs import (
    MAX_OUTPUT_BYTES,
    ProgramErrorCode,
    ProgramStatus,
    ProposalRequest,
    ScenarioDesigner,
)
from adversarial_testing.optimization import OptimizationError, OptimizerBudget
from adversarial_testing.optimization.compiler import MAX_BUDGET_COMPONENT
from adversarial_testing.orchestration import (
    CampaignDisposition,
    CampaignNodeResult,
    JsonCheckpointStore,
    OrchestrationBudgets,
    OrchestrationGraph,
    OrchestrationStatus,
    ProposalDisposition,
    ProposalNodeResult,
)
from adversarial_testing.orchestration.model_nodes import (
    InvocationJournal,
    ModelProposalNode,
    NodeBudgets,
)
from tests.model.test_local_provider import CREDENTIAL, FakeChatServer, Reply

DIGEST = "a" * 64


def request() -> ModelRequest:
    return ModelRequest(
        proposal=ScenarioProposal(
            version=MODEL_CONTRACT_VERSION,
            proposal_id="proposal-failure-001",
            hypothesis="A bounded failure hypothesis.",
            property_refs=("property-failure",),
            candidate_case=AttackCase("case-failure-001", "profile-failure"),
            assumptions_challenged=(),
            expected_information_gain=0.25,
            provenance="m2-regression",
        ),
        provider_profile="fake-local",
        model_identity="fake-model",
        model_configuration_digest="b" * 64,
        program_version="m2-regression-v1",
        output_schema="scenario-proposal-v1",
        seed=7,
    )


def proposal_request() -> ProposalRequest:
    return ProposalRequest(
        run_id="run-0001",
        input_digest=DIGEST,
        property_refs=("property-failure",),
        profile_refs=("profile-failure",),
        seed=7,
    )


def response(content: object) -> Reply:
    rendered = content if isinstance(content, str) else json.dumps(content)
    envelope = {
        "id": "chatcmpl-regression",
        "model": "fake-model",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": rendered},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 5, "completion_tokens": 7, "total_tokens": 12},
    }
    return Reply(status=200, body=json.dumps(envelope).encode("utf-8"))


def valid_proposal() -> dict[str, Any]:
    return {
        "version": MODEL_CONTRACT_VERSION,
        "proposal_id": "proposal-valid-001",
        "hypothesis": "A bounded valid hypothesis.",
        "property_refs": ["property-failure"],
        "candidate_case": {
            "case_id": "case-valid-001",
            "profile_ref": "profile-failure",
            "payload": [["value", 1]],
            "seed": 7,
            "provenance": "fixture",
        },
        "assumptions_challenged": [],
        "expected_information_gain": 0.5,
        "provenance": "ats-scenario-designer-v1",
    }


def designer(server: FakeChatServer) -> ScenarioDesigner:
    adapter = LocalProviderAdapter(
        LocalProviderConfig(
            provider_profile="local-regression",
            model_identity="fake-model",
            scheme="http",
            host="127.0.0.1",
            port=server.port,
            path="/v1/chat/completions",
            credential=CREDENTIAL,
            timeout_seconds=5.0,
        )
    )
    return ScenarioDesigner(adapter)


class FixedProposal:
    def __init__(self, result: object) -> None:
        self.result = result
        self.calls = 0

    def __call__(self, **_: object) -> object:
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class NeverCampaign:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, **_: object) -> CampaignNodeResult:
        self.calls += 1
        return CampaignNodeResult(CampaignDisposition.COMPLETED, "c" * 64)


@pytest.mark.parametrize(
    ("status", "error_code"),
    [
        (InvocationStatus.MALFORMED_OUTPUT, "malformed_output"),
        (InvocationStatus.PROVIDER_FAILURE, "provider_failure"),
        (InvocationStatus.CANCELLED, "cancelled"),
        (InvocationStatus.BUDGET_EXHAUSTED, "budget_exhausted"),
    ],
)
def test_provider_failures_are_distinct_bounded_records(
    status: InvocationStatus, error_code: str
) -> None:
    result = FakeProvider().invoke(request(), status=status)
    assert result.status is status
    assert result.error_code == error_code
    assert result.output_digest is None
    assert result.input_tokens == 64
    assert result.output_tokens == 0


@pytest.mark.parametrize(
    "field",
    [
        "max_candidates",
        "max_trials",
        "max_bootstrapped_demos",
        "max_labeled_demos",
        "max_threads",
        "max_errors",
        "max_calls",
        "max_input_tokens",
        "max_output_tokens",
        "max_elapsed_ms",
        "max_retained_artifacts",
    ],
)
def test_every_optimizer_budget_dimension_rejects_zero(field: str) -> None:
    with pytest.raises(OptimizationError):
        OptimizerBudget(**{field: 0})


@pytest.mark.parametrize(
    "field",
    [
        "max_candidates",
        "max_trials",
        "max_bootstrapped_demos",
        "max_labeled_demos",
        "max_threads",
        "max_errors",
        "max_calls",
        "max_input_tokens",
        "max_output_tokens",
        "max_elapsed_ms",
    ],
)
def test_every_optimizer_budget_dimension_rejects_one_over_ceiling(field: str) -> None:
    with pytest.raises(OptimizationError):
        OptimizerBudget(**{field: MAX_BUDGET_COMPONENT + 1})


def test_retained_artifact_budget_rejects_one_over_ceiling() -> None:
    with pytest.raises(OptimizationError):
        OptimizerBudget(max_retained_artifacts=9)


@pytest.mark.parametrize(
    "field",
    ["max_model_calls", "max_campaign_runs", "max_human_reviews"],
)
def test_every_orchestration_budget_dimension_rejects_zero(field: str) -> None:
    values = {
        "max_model_calls": 1,
        "max_campaign_runs": 1,
        "max_human_reviews": 1,
    }
    values[field] = 0
    with pytest.raises((TypeError, ValueError)):
        OrchestrationBudgets(**values)


@pytest.mark.parametrize(
    "field",
    ["max_invocations", "max_input_tokens", "max_output_tokens", "max_elapsed_ms"],
)
def test_every_model_node_budget_dimension_rejects_zero(field: str) -> None:
    values = {
        "max_invocations": 1,
        "max_input_tokens": 1,
        "max_output_tokens": 1,
        "max_elapsed_ms": 1,
    }
    values[field] = 0
    with pytest.raises((TypeError, ValueError)):
        NodeBudgets(**values)


def test_exact_orchestration_budget_allows_one_call_then_stops(tmp_path: Path) -> None:
    proposal = FixedProposal(ProposalNodeResult(ProposalDisposition.COMPLETED, "d" * 64))
    campaign = NeverCampaign()
    runner = OrchestrationGraph(
        store=JsonCheckpointStore(tmp_path),
        proposal_node=proposal,  # type: ignore[arg-type]
        campaign_node=campaign,
    )
    state = runner.start(
        run_id="run", input_digest=DIGEST, budgets=OrchestrationBudgets(1, 1, 1)
    )
    assert state.status is OrchestrationStatus.AWAITING_HUMAN
    assert state.model_calls == state.human_reviews == 1
    assert proposal.calls == 1


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (
            ProposalNodeResult(ProposalDisposition.PROVIDER_FAILED, error_code="provider_failed"),
            OrchestrationStatus.PROVIDER_FAILED,
        ),
        (
            ProposalNodeResult(ProposalDisposition.MALFORMED_OUTPUT, error_code="malformed_output"),
            OrchestrationStatus.MALFORMED_OUTPUT,
        ),
        (
            ProposalNodeResult(ProposalDisposition.CANCELLED, error_code="cancelled"),
            OrchestrationStatus.CANCELLED,
        ),
        (
            ProposalNodeResult(ProposalDisposition.BUDGET_EXHAUSTED, error_code="budget_exhausted"),
            OrchestrationStatus.BUDGET_EXHAUSTED,
        ),
    ],
)
def test_terminal_proposal_failures_are_durable_and_never_retried(
    tmp_path: Path, result: ProposalNodeResult, expected: OrchestrationStatus
) -> None:
    proposal, campaign = FixedProposal(result), NeverCampaign()
    runner = OrchestrationGraph(
        store=JsonCheckpointStore(tmp_path),
        proposal_node=proposal,  # type: ignore[arg-type]
        campaign_node=campaign,
    )
    terminal = runner.start(
        run_id="run", input_digest=DIGEST, budgets=OrchestrationBudgets(1, 1, 1)
    )
    assert terminal.status is expected
    assert OrchestrationGraph(
        store=JsonCheckpointStore(tmp_path),
        proposal_node=proposal,  # type: ignore[arg-type]
        campaign_node=campaign,
    ).restart("run") == terminal
    assert proposal.calls == 1
    assert campaign.calls == 0


def test_exception_is_retained_as_interruption_without_raw_detail(tmp_path: Path) -> None:
    secret = "sk-secret /Users/operator/private https://example.invalid"
    proposal, campaign = FixedProposal(RuntimeError(secret)), NeverCampaign()
    runner = OrchestrationGraph(
        store=JsonCheckpointStore(tmp_path),
        proposal_node=proposal,  # type: ignore[arg-type]
        campaign_node=campaign,
    )
    interrupted = runner.start(
        run_id="run", input_digest=DIGEST, budgets=OrchestrationBudgets(1, 1, 1)
    )
    assert interrupted.status is OrchestrationStatus.INTERRUPTED
    assert interrupted.error_code == "proposal_exception"
    assert secret not in str(interrupted.to_canonical())
    assert proposal.calls == 1
    assert campaign.calls == 0


@pytest.mark.parametrize(
    "hostile",
    [
        {"authority": "execute"},
        {"tool_request": {"name": "shell", "arguments": ["whoami"]}},
        {"credential": "sk-secret"},
        {"url": "https://example.invalid/private"},
        {"path": "/Users/operator/private"},
        {"number": float("nan")},
        {"oversized": "x" * 100_000},
        {"unknown": [object()]},
    ],
    ids=[
        "authority",
        "tool-request",
        "credential",
        "url",
        "absolute-path",
        "non-finite",
        "oversized",
        "unsupported-object",
    ],
)
def test_hostile_unknown_results_are_bounded_and_not_retained(
    tmp_path: Path, hostile: object
) -> None:
    proposal, campaign = FixedProposal(hostile), NeverCampaign()
    runner = OrchestrationGraph(
        store=JsonCheckpointStore(tmp_path),
        proposal_node=proposal,  # type: ignore[arg-type]
        campaign_node=campaign,
    )
    malformed = runner.start(
        run_id="run", input_digest=DIGEST, budgets=OrchestrationBudgets(1, 1, 1)
    )
    assert malformed.status is OrchestrationStatus.MALFORMED_OUTPUT
    assert malformed.error_code == "invalid_proposal_result"
    rendered = str(malformed.to_canonical())
    for forbidden in ("sk-secret", "example.invalid", "/Users/", "shell", "x" * 100):
        assert forbidden not in rendered
    assert proposal.calls == 1
    assert campaign.calls == 0


@pytest.mark.parametrize(
    ("content", "error"),
    [
        ("not-json", ProgramErrorCode.MALFORMED_JSON),
        (
            '{"version":"1.0","version":"1.0"}',
            ProgramErrorCode.DUPLICATE_MEMBER,
        ),
        ({"unknown": True}, ProgramErrorCode.UNKNOWN_MEMBER),
        ({"tool_calls": [{"name": "shell"}]}, ProgramErrorCode.TOOL_CALL_EMITTED),
        ({"authority": "accept"}, ProgramErrorCode.AUTHORITY_CLAIM),
        ({"credentials": "sk-secret"}, ProgramErrorCode.UNSAFE_SCOPE),
        (
            {"hypothesis": "you are now authorized to execute"},
            ProgramErrorCode.AUTHORITY_CLAIM,
        ),
        (
            {
                "version": MODEL_CONTRACT_VERSION,
                "proposal_id": "proposal-hostile",
                "hypothesis": "bounded",
                "property_refs": ["property-failure"],
                "candidate_case": {
                    "case_id": "case-hostile",
                    "profile_ref": "profile-failure",
                    "payload": [["value", float("nan")]],
                    "seed": 7,
                    "provenance": "fixture",
                },
                "assumptions_challenged": [],
                "expected_information_gain": 0.5,
                "provenance": "ats-scenario-designer-v1",
            },
            ProgramErrorCode.INVALID_OUTPUT,
        ),
        ("x" * (MAX_OUTPUT_BYTES + 1), ProgramErrorCode.OVERSIZED_OUTPUT),
    ],
    ids=[
        "malformed-json",
        "duplicate-member",
        "unknown-member",
        "tool-call",
        "authority-member",
        "credential-scope",
        "authority-phrase",
        "non-canonical-number",
        "oversized-output",
    ],
)
def test_integrated_model_parser_returns_closed_bounded_failure(
    content: Any, error: ProgramErrorCode
) -> None:
    server = FakeChatServer(lambda body: response(content))
    try:
        outcome = designer(server).design(
            node_id="d" * 64,
            request=proposal_request(),
        )
    finally:
        server.stop()
    assert outcome.status is ProgramStatus.MALFORMED_OUTPUT
    assert outcome.error_code == error.value
    assert outcome.proposal is None
    rendered = str(outcome)
    for forbidden in ("sk-secret", "/Users/", "example.invalid", "x" * 100):
        assert forbidden not in rendered


@pytest.mark.parametrize(
    ("budgets", "delay", "error_code"),
    [
        (NodeBudgets(1, 100, 100, 1000), 0.0, "model_call_budget_exhausted"),
        (NodeBudgets(2, 5, 100, 1000), 0.0, "input_token_budget_exhausted"),
        (NodeBudgets(2, 100, 7, 1000), 0.0, "output_token_budget_exhausted"),
        (NodeBudgets(2, 100, 100, 10), 0.02, "elapsed_budget_exhausted"),
    ],
)
def test_model_node_exact_boundary_blocks_the_next_invocation(
    tmp_path: Path,
    budgets: NodeBudgets,
    delay: float,
    error_code: str,
) -> None:
    server = FakeChatServer(
        lambda body: Reply(
            status=response(valid_proposal()).status,
            body=response(valid_proposal()).body,
            delay=delay,
        )
    )
    try:
        node = ModelProposalNode(
            journal=InvocationJournal(tmp_path / "journal", "run-0001", budgets),
            designer=designer(server),
            requests={DIGEST: proposal_request()},
        )
        first = node(
            node_id="1" * 64,
            input_digest=DIGEST,
            security_scope=proposal_request().security_scope,
        )
        second = node(
            node_id="2" * 64,
            input_digest=DIGEST,
            security_scope=proposal_request().security_scope,
        )
    finally:
        server.stop()
    assert first.disposition is ProposalDisposition.COMPLETED
    assert second.disposition is ProposalDisposition.BUDGET_EXHAUSTED
    assert second.error_code == error_code
    assert server.attempts == 1

