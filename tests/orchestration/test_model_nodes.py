"""Durability, budget, and advisory-only tests for the TASK-010 orchestration bridge.

The model behind the bridge is an in-process loopback fake. Restarts are simulated by constructing
a second node over the same journal directory, which is exactly what a process restart does.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from adversarial_testing.model.contracts import SecurityScope
from adversarial_testing.model.local_provider import LocalProviderAdapter, LocalProviderConfig
from adversarial_testing.model.programs import (
    CRITIC_PROGRAM_VERSION,
    CritiqueRequest,
    IndependentCritic,
    ProposalRequest,
    ScenarioDesigner,
)
from adversarial_testing.orchestration.graph import ProposalDisposition
from adversarial_testing.orchestration.model_nodes import (
    CritiqueDisposition,
    CritiqueNodeResult,
    DurableInvocationInterrupted,
    InvocationDisposition,
    InvocationJournal,
    JournalEntry,
    JournalError,
    ModelCritiqueNode,
    ModelProposalNode,
    NodeBudgets,
    NodeKind,
    NodeUsage,
)
from tests.model.test_local_provider import CREDENTIAL, FakeChatServer, Reply

NODE_ID = "d" * 64
OTHER_NODE = "e" * 64
DIGEST = "a" * 64

PROPOSAL_DOC = {
    "version": "1.0",
    "proposal_id": "proposal-000001",
    "hypothesis": "A nested archive path defeats the sanitizer's second decode pass.",
    "property_refs": ["property-001"],
    "candidate_case": {
        "case_id": "case-000001",
        "profile_ref": "profile-001",
        "payload": [["depth", 3]],
        "seed": 11,
        "provenance": CRITIC_PROGRAM_VERSION,
    },
    "assumptions_challenged": ["The sanitizer applies one decode pass."],
    "expected_information_gain": 0.5,
    "provenance": "ats-scenario-designer-v1",
}


def budgets(**changes: int) -> NodeBudgets:
    values = {
        "max_invocations": 8,
        "max_input_tokens": 100_000,
        "max_output_tokens": 100_000,
        "max_elapsed_ms": 600_000,
    }
    values.update(changes)
    return NodeBudgets(**values)


def proposal_request(**changes: Any) -> ProposalRequest:
    values: dict[str, Any] = {
        "run_id": "run-0001",
        "input_digest": DIGEST,
        "property_refs": ("property-001",),
        "profile_refs": ("profile-001",),
        "seed": 11,
    }
    values.update(changes)
    return ProposalRequest(**values)


def critique_request(**changes: Any) -> CritiqueRequest:
    values: dict[str, Any] = {
        "run_id": "run-0001",
        "finding_id": "finding-000001",
        "explanation": "The kernel recorded a policy violation for the retained case.",
        "evidence_digests": (DIGEST,),
        "seed": 11,
    }
    values.update(changes)
    return CritiqueRequest(**values)


def reply(document: Any) -> Reply:
    content = document if isinstance(document, str) else json.dumps(document)
    envelope = {
        "id": "chatcmpl-1",
        "model": "local-model",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 40, "completion_tokens": 25, "total_tokens": 65},
    }
    return Reply(status=200, body=json.dumps(envelope).encode("utf-8"))


class Harness:
    """One fake endpoint plus a journal directory that survives node restarts."""

    def __init__(self, root: Path, respond: Any = None, limits: NodeBudgets | None = None) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.limits = limits or budgets()
        self.server = FakeChatServer(respond or (lambda body: reply(PROPOSAL_DOC)))

    @property
    def attempts(self) -> int:
        return self.server.attempts

    def config(self) -> LocalProviderConfig:
        return LocalProviderConfig(
            provider_profile="local-strata",
            model_identity="local-model",
            scheme="http",
            host="127.0.0.1",
            port=self.server.port,
            path="/v1/chat/completions",
            credential=CREDENTIAL,
            timeout_seconds=5.0,
        )

    def journal(self, run_id: str = "run-0001") -> InvocationJournal:
        return InvocationJournal(self.root, run_id, self.limits)

    def proposal_node(
        self, requests: dict[str, ProposalRequest] | None = None, run_id: str = "run-0001"
    ) -> ModelProposalNode:
        adapter = LocalProviderAdapter(self.config())
        return ModelProposalNode(
            journal=self.journal(run_id),
            designer=ScenarioDesigner(adapter),
            requests=requests if requests is not None else {DIGEST: proposal_request()},
        )

    def critique_node(self, run_id: str = "run-0001") -> ModelCritiqueNode:
        adapter = LocalProviderAdapter(self.config())
        return ModelCritiqueNode(journal=self.journal(run_id), critic=IndependentCritic(adapter))

    def stop(self) -> None:
        self.server.stop()


@pytest.fixture()
def harness(tmp_path: Path) -> Any:
    owned: list[Harness] = []

    def build(respond: Any = None, limits: NodeBudgets | None = None) -> Harness:
        candidate = Harness(tmp_path / "journal", respond, limits)
        owned.append(candidate)
        return candidate

    yield build
    for candidate in owned:
        candidate.stop()


def call(node: ModelProposalNode, node_id: str = NODE_ID, **changes: Any) -> Any:
    values: dict[str, Any] = {
        "node_id": node_id,
        "input_digest": DIGEST,
        "security_scope": SecurityScope.LOCAL_ONLY,
    }
    values.update(changes)
    return node(**values)


def test_completed_proposal_is_never_repeated_after_restart(harness: Any) -> None:
    env = harness()
    first = env.proposal_node()
    result = call(first)
    assert result.disposition is ProposalDisposition.COMPLETED
    assert result.output_digest is not None
    assert env.attempts == 1

    restarted = env.proposal_node()
    again = call(restarted)
    assert again == result
    assert env.attempts == 1
    assert restarted.journal.usage().invocations == 1


def test_failed_invocation_is_retained_and_not_retried(harness: Any) -> None:
    env = harness(lambda body: Reply(status=503, body=b'{"error": "unavailable"}'))
    result = call(env.proposal_node())
    assert result.disposition is ProposalDisposition.PROVIDER_FAILED
    assert result.error_code == "http_error"
    assert env.attempts == 1
    assert call(env.proposal_node()) == result
    assert env.attempts == 1


def test_malformed_output_is_distinct_from_provider_failure(harness: Any) -> None:
    env = harness(lambda body: reply("this is not json"))
    result = call(env.proposal_node())
    assert result.disposition is ProposalDisposition.MALFORMED_OUTPUT
    assert result.error_code == "malformed_json"
    assert call(env.proposal_node()) == result
    assert env.attempts == 1


def test_cancelled_invocation_is_distinct_and_retained(harness: Any) -> None:
    env = harness()
    node = env.proposal_node()

    def cancel(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    object.__setattr__(node._designer._adapter, "_exchange", cancel)
    result = call(node)
    assert result.disposition is ProposalDisposition.CANCELLED
    assert result.error_code == "cancelled"
    assert call(env.proposal_node()) == result
    assert env.attempts == 0


def test_exhausted_call_budget_stays_distinct_from_failure(harness: Any) -> None:
    env = harness(limits=budgets(max_invocations=1))
    first = call(env.proposal_node(), NODE_ID)
    assert first.disposition is ProposalDisposition.COMPLETED
    second = call(env.proposal_node(), OTHER_NODE)
    assert second.disposition is ProposalDisposition.BUDGET_EXHAUSTED
    assert second.error_code == "model_call_budget_exhausted"
    assert env.attempts == 1
    assert call(env.proposal_node(), OTHER_NODE) == second


@pytest.mark.parametrize(
    ("limits", "expected"),
    [
        (budgets(max_input_tokens=1), "input_token_budget_exhausted"),
        (budgets(max_output_tokens=1), "output_token_budget_exhausted"),
        (budgets(max_elapsed_ms=1), "elapsed_budget_exhausted"),
    ],
)
def test_token_and_elapsed_budgets_are_charged(harness: Any, limits: NodeBudgets, expected: str) -> None:
    env = harness(limits=limits)
    first = call(env.proposal_node(), NODE_ID)
    assert first.disposition is ProposalDisposition.COMPLETED
    second = call(env.proposal_node(), OTHER_NODE)
    assert second.disposition is ProposalDisposition.BUDGET_EXHAUSTED
    assert second.error_code == expected
    assert env.attempts == 1


def test_usage_only_grows_across_restarts(harness: Any) -> None:
    env = harness()
    call(env.proposal_node(), NODE_ID)
    before = env.journal().usage()
    assert before.invocations == 1
    assert before.input_tokens == 40
    assert before.output_tokens == 25
    restarted = env.journal()
    assert restarted.usage() == before
    assert restarted.usage().elapsed_ms >= 0


def test_ambiguous_receipt_is_reported_and_never_reissued(harness: Any) -> None:
    env = harness()
    journal = env.journal()
    journal.begin(NODE_ID, NodeKind.PROPOSAL)
    assert env.attempts == 0
    with pytest.raises(DurableInvocationInterrupted):
        call(env.proposal_node())
    assert env.attempts == 0
    entry = journal.entry(NODE_ID)
    assert entry is not None
    assert entry.disposition is InvocationDisposition.STARTED


def test_interrupted_disposition_can_be_recorded_explicitly(harness: Any) -> None:
    env = harness()
    journal = env.journal()
    journal.begin(NODE_ID, NodeKind.CRITIQUE)
    journal.settle(
        NODE_ID,
        InvocationDisposition.INTERRUPTED,
        usage=NodeUsage(),
        error_code="interrupted",
    )
    result = env.critique_node()(node_id=NODE_ID, request=critique_request())
    assert result.disposition is CritiqueDisposition.PROVIDER_FAILED
    assert result.error_code == "interrupted"
    assert env.attempts == 0


def test_critique_node_completes_once_and_replays(harness: Any) -> None:
    env = harness(lambda body: reply(_critique_document()))
    result = env.critique_node()(node_id=NODE_ID, request=critique_request())
    assert result.disposition is CritiqueDisposition.COMPLETED
    assert result.output_digest is not None
    assert env.attempts == 1
    assert env.critique_node()(node_id=NODE_ID, request=critique_request()) == result
    assert env.attempts == 1


def test_critique_budget_exhaustion_is_distinct(harness: Any) -> None:
    env = harness(lambda body: reply(_critique_document()), limits=budgets(max_invocations=1))
    assert env.critique_node()(node_id=NODE_ID, request=critique_request()).disposition is (
        CritiqueDisposition.COMPLETED
    )
    exhausted = env.critique_node()(node_id=OTHER_NODE, request=critique_request())
    assert exhausted.disposition is CritiqueDisposition.BUDGET_EXHAUSTED
    assert exhausted.error_code == "model_call_budget_exhausted"
    assert env.attempts == 1


def test_critique_rejects_unsupported_scope_without_contacting_the_model(harness: Any) -> None:
    env = harness()
    for scope in (SecurityScope.PUBLIC_SANITIZED, SecurityScope.PROHIBITED_EXTERNAL):
        result = env.critique_node()(node_id=NODE_ID, security_scope=scope)
        assert result.disposition is CritiqueDisposition.PROVIDER_FAILED
        assert result.error_code == "unsafe_scope"
    assert env.attempts == 0
    assert env.journal().entry(NODE_ID) is None


def test_proposal_rejects_unsupported_scope_without_a_receipt(harness: Any) -> None:
    env = harness()
    result = call(env.proposal_node(), security_scope=SecurityScope.PUBLIC_SANITIZED)
    assert result.disposition is ProposalDisposition.PROVIDER_FAILED
    assert result.error_code == "unsafe_scope"
    assert env.attempts == 0
    assert env.journal().entry(NODE_ID) is None


def test_missing_bounded_input_is_malformed_not_invented(harness: Any) -> None:
    env = harness()
    node = env.proposal_node(requests={})
    result = call(node)
    assert result.disposition is ProposalDisposition.MALFORMED_OUTPUT
    assert result.error_code == "proposal_request_missing"
    assert env.attempts == 0
    assert call(env.proposal_node(requests={})) == result


def test_journal_is_confined_and_canonical(harness: Any) -> None:
    env = harness()
    call(env.proposal_node())
    files = list(env.root.glob("*.json"))
    assert files == [env.root / "run-0001.json"]
    payload = files[0].read_bytes()
    assert CREDENTIAL.encode() not in payload
    assert b"/projects" not in payload and b"/home" not in payload
    document = json.loads(payload)
    assert sorted(document) == ["budgets", "entries", "run_id", "usage", "version"]
    assert sorted(document["entries"][0]) == [
        "attempt",
        "disposition",
        "error_code",
        "kind",
        "node_id",
        "output_digest",
        "usage",
    ]
    assert document["entries"][0]["disposition"] == "completed"


def test_journal_rejects_tampering(harness: Any) -> None:
    env = harness()
    call(env.proposal_node())
    path = env.root / "run-0001.json"
    document = json.loads(path.read_text())
    document["usage"]["invocations"] = 99
    path.write_text(json.dumps(document, sort_keys=True, separators=(",", ":")))
    with pytest.raises(JournalError):
        env.journal().usage()


def test_journal_rejects_non_canonical_bytes(harness: Any) -> None:
    env = harness()
    call(env.proposal_node())
    path = env.root / "run-0001.json"
    path.write_bytes(path.read_bytes().replace(b"}", b" }", 1))
    with pytest.raises(JournalError):
        env.journal().usage()


def test_journal_rejects_unknown_members(harness: Any) -> None:
    env = harness()
    call(env.proposal_node())
    path = env.root / "run-0001.json"
    document = json.loads(path.read_text())
    document["extra"] = 1
    path.write_text(json.dumps(document, sort_keys=True, separators=(",", ":")))
    with pytest.raises(JournalError):
        env.journal().usage()


def test_journal_rejects_duplicate_members(harness: Any) -> None:
    env = harness()
    call(env.proposal_node())
    path = env.root / "run-0001.json"
    original = path.read_text()
    tampered = original.replace(
        '"version":"1.0"', '"version":"1.0","version":"1.0"', 1
    )
    path.write_text(tampered)
    with pytest.raises(JournalError):
        env.journal().usage()


def test_journal_rejects_a_symlinked_path(harness: Any) -> None:
    env = harness()
    target = env.root.parent / "elsewhere.json"
    target.write_text("{}")
    try:
        (env.root / "run-0001.json").symlink_to(target)
    except OSError as error:
        pytest.skip(f"host cannot create symlink fixture: {error}")
    with pytest.raises(JournalError):
        env.journal().usage()


def test_journal_refuses_mismatched_budgets(harness: Any) -> None:
    env = harness()
    call(env.proposal_node())
    with pytest.raises(JournalError):
        InvocationJournal(env.root, "run-0001", budgets(max_invocations=99))


@pytest.mark.parametrize("run_id", ["../escape", "a" * 65, "run 1", "", "run/../x"])
def test_journal_refuses_unsafe_run_names(harness: Any, run_id: str) -> None:
    env = harness()
    with pytest.raises((JournalError, ValueError)):
        env.journal(run_id)


def test_journal_retains_an_overshoot_so_budgets_cannot_be_erased(harness: Any) -> None:
    env = harness()
    journal = env.journal()
    journal.begin(NODE_ID, NodeKind.PROPOSAL)
    journal.settle(
        NODE_ID,
        InvocationDisposition.COMPLETED,
        usage=NodeUsage(input_tokens=10**9),
        output_digest="f" * 64,
    )
    assert journal.usage().input_tokens == 10**9
    reloaded = env.journal().usage()
    assert reloaded.input_tokens == 10**9
    assert not reloaded.within(env.limits)


def test_settlement_requires_a_started_receipt(harness: Any) -> None:
    env = harness()
    journal = env.journal()
    with pytest.raises(JournalError):
        journal.settle(
            NODE_ID,
            InvocationDisposition.COMPLETED,
            usage=NodeUsage(),
            output_digest="f" * 64,
        )


def test_settlement_rejects_a_non_terminal_disposition(harness: Any) -> None:
    env = harness()
    journal = env.journal()
    journal.begin(NODE_ID, NodeKind.PROPOSAL)
    with pytest.raises(JournalError):
        journal.settle(NODE_ID, InvocationDisposition.STARTED, usage=NodeUsage())


def test_journal_entries_are_unique_per_node_identity(harness: Any) -> None:
    env = harness()
    call(env.proposal_node(), NODE_ID)
    call(env.proposal_node(), OTHER_NODE)
    entries = env.journal().entries()
    assert len(entries) == 2
    assert len({entry.node_id for entry in entries}) == 2
    assert env.attempts == 2


def test_nodes_validate_their_protocols(harness: Any) -> None:
    env = harness()
    with pytest.raises(TypeError):
        ModelProposalNode(journal=object(), designer=ScenarioDesigner(object()))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ModelProposalNode(
            journal=env.journal(), designer="designer"  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        ModelCritiqueNode(journal=env.journal(), critic="critic")  # type: ignore[arg-type]


def test_node_results_are_closed(harness: Any) -> None:
    with pytest.raises(ValueError):
        CritiqueNodeResult(CritiqueDisposition.COMPLETED, error_code="x")
    with pytest.raises(ValueError):
        CritiqueNodeResult(CritiqueDisposition.PROVIDER_FAILED)
    with pytest.raises(ValueError):
        CritiqueNodeResult(CritiqueDisposition.PROVIDER_FAILED, output_digest="f" * 64)
    with pytest.raises(TypeError):
        CritiqueNodeResult("completed", "f" * 64)  # type: ignore[arg-type]


def test_usage_and_budgets_reject_unsafe_values() -> None:
    with pytest.raises(ValueError):
        NodeUsage(invocations=-1)
    with pytest.raises(ValueError):
        NodeBudgets(max_invocations=0, max_input_tokens=1, max_output_tokens=1, max_elapsed_ms=1)
    with pytest.raises(TypeError):
        NodeBudgets(max_invocations=1.5, max_input_tokens=1, max_output_tokens=1, max_elapsed_ms=1)
    with pytest.raises(ValueError):
        JournalEntry(
            "f" * 64,
            NodeKind.PROPOSAL,
            InvocationDisposition.STARTED,
            1,
            None,
            "x",
            NodeUsage(),
        )
    with pytest.raises(ValueError):
        JournalEntry(
            "f" * 64,
            NodeKind.PROPOSAL,
            InvocationDisposition.COMPLETED,
            1,
            "f" * 64,
            "x",
            NodeUsage(),
        )


def test_bridge_adds_no_graph_or_state_change() -> None:
    from adversarial_testing.orchestration import graph, state

    assert not hasattr(graph, "CritiqueDisposition")
    assert not hasattr(graph, "InvocationJournal")
    assert not hasattr(state, "ModelInvocationRecord")
    assert not hasattr(state, "InvocationJournal")
    assert [member.value for member in ProposalDisposition] == [
        "completed",
        "provider_failed",
        "malformed_output",
        "cancelled",
        "budget_exhausted",
    ]
    assert [member.value for member in CritiqueDisposition] == [
        member.value for member in ProposalDisposition
    ]


def test_bridge_exposes_no_execution_capability(harness: Any) -> None:
    env = harness()
    for node in (env.proposal_node(), env.critique_node()):
        for name in dir(node):
            assert not any(
                forbidden in name.lower()
                for forbidden in (
                    "execute",
                    "classify",
                    "mutate",
                    "select",
                    "broaden",
                    "tci",
                    "dspy",
                    "cache",
                )
            )


def _critique_document() -> dict[str, Any]:
    return {
        "version": "1.0",
        "critique_id": "critique-000001",
        "finding_id": "finding-000001",
        "evidence_digests": [DIGEST],
        "verdict": "ambiguous",
        "rationale": "The retained evidence does not settle the claim.",
        "missing_evidence_refs": ["evidence-exec-trace"],
        "provenance": CRITIC_PROGRAM_VERSION,
    }
