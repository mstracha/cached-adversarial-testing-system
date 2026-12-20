"""LangGraph coordination over closed, durable ATS orchestration state."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, TypedDict, cast

from langgraph.graph import END, START, StateGraph

from adversarial_testing.campaign.models import canonical_digest, require_digest, require_identifier
from adversarial_testing.model.contracts import SecurityScope
from adversarial_testing.orchestration.state import (
    JsonCheckpointStore,
    OrchestrationBudgets,
    OrchestrationState,
    OrchestrationStatus,
)


class ProposalDisposition(str, Enum):
    COMPLETED = "completed"
    PROVIDER_FAILED = "provider_failed"
    MALFORMED_OUTPUT = "malformed_output"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget_exhausted"


class CampaignDisposition(str, Enum):
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget_exhausted"


@dataclass(frozen=True, slots=True)
class ProposalNodeResult:
    disposition: ProposalDisposition
    output_digest: str | None = None
    error_code: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.disposition, ProposalDisposition):
            raise TypeError("disposition must be ProposalDisposition")
        _validate_result(self.disposition is ProposalDisposition.COMPLETED, self.output_digest, self.error_code)


@dataclass(frozen=True, slots=True)
class CampaignNodeResult:
    disposition: CampaignDisposition
    result_digest: str | None = None
    error_code: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.disposition, CampaignDisposition):
            raise TypeError("disposition must be CampaignDisposition")
        _validate_result(self.disposition is CampaignDisposition.COMPLETED, self.result_digest, self.error_code)


class ProposalNode(Protocol):
    def __call__(
        self,
        *,
        node_id: str,
        input_digest: str,
        security_scope: SecurityScope,
    ) -> ProposalNodeResult: ...


class CampaignNode(Protocol):
    def __call__(
        self,
        *,
        node_id: str,
        proposal_output_digest: str,
    ) -> CampaignNodeResult: ...


class _GraphDocument(TypedDict):
    document: dict[str, Any]


class OrchestrationGraph:
    """Run only two injected capabilities behind durable, at-most-once receipts.

    A started receipt is saved before invoking either capability. If the process
    disappears in the ambiguity window, restart records ``interrupted`` and does
    not repeat the call. This favors explicit reconciliation over duplicated work.
    """

    def __init__(
        self,
        *,
        store: JsonCheckpointStore,
        proposal_node: ProposalNode,
        campaign_node: CampaignNode,
    ) -> None:
        self._store = store
        self._proposal_node = proposal_node
        self._campaign_node = campaign_node
        builder: StateGraph[_GraphDocument] = StateGraph(_GraphDocument)
        builder.add_node("dispatch", self._dispatch)
        builder.add_node("proposal", self._proposal)  # type: ignore[arg-type]
        builder.add_node("campaign", self._campaign)  # type: ignore[arg-type]
        builder.add_edge(START, "dispatch")
        builder.add_conditional_edges(
            "dispatch",
            self._route,
            {"proposal": "proposal", "campaign": "campaign", "end": END},
        )
        builder.add_edge("proposal", END)
        builder.add_edge("campaign", END)
        self._compiled = builder.compile()

    def start(
        self,
        *,
        run_id: str,
        input_digest: str,
        budgets: OrchestrationBudgets,
        security_scope: SecurityScope = SecurityScope.LOCAL_ONLY,
    ) -> OrchestrationState:
        state = OrchestrationState.create(
            run_id=run_id,
            input_digest=input_digest,
            budgets=budgets,
            security_scope=security_scope,
        )
        self._store.create(state)
        return self._invoke(state)

    def restart(self, run_id: str) -> OrchestrationState:
        state = self._store.load(run_id)
        if state.status in {
            OrchestrationStatus.PROPOSAL_RUNNING,
            OrchestrationStatus.CAMPAIGN_RUNNING,
        }:
            state = state.evolve(
                status=OrchestrationStatus.INTERRUPTED,
                error_code="ambiguous_node_completion",
            )
            self._store.save(state)
            return state
        if state.terminal or state.status is OrchestrationStatus.AWAITING_HUMAN:
            return state
        return self._invoke(state)

    def resume(self, run_id: str, *, approved: bool) -> OrchestrationState:
        if not isinstance(approved, bool):
            raise TypeError("approved must be bool")
        state = self._store.load(run_id)
        if state.status is not OrchestrationStatus.AWAITING_HUMAN:
            raise ValueError("only awaiting_human state can be resumed")
        state = state.evolve(
            status=(OrchestrationStatus.APPROVED if approved else OrchestrationStatus.CANCELLED),
            cancellation_requested=not approved,
        )
        self._store.save(state)
        return self._invoke(state) if approved else state

    def cancel(self, run_id: str) -> OrchestrationState:
        state = self._store.load(run_id)
        if state.terminal:
            return state
        state = state.evolve(
            status=OrchestrationStatus.CANCELLED,
            cancellation_requested=True,
        )
        self._store.save(state)
        return state

    @staticmethod
    def _dispatch(state: _GraphDocument) -> dict[str, object]:
        OrchestrationState.from_mapping(state["document"])
        return {}

    @staticmethod
    def _route(state: _GraphDocument) -> str:
        document = OrchestrationState.from_mapping(state["document"])
        if document.status is OrchestrationStatus.CREATED:
            return "proposal"
        if document.status is OrchestrationStatus.APPROVED:
            return "campaign"
        return "end"

    def _proposal(self, graph_state: _GraphDocument) -> _GraphDocument:
        state = OrchestrationState.from_mapping(graph_state["document"])
        if state.cancellation_requested:
            return self._saved(state.evolve(status=OrchestrationStatus.CANCELLED))
        if state.model_calls >= state.budgets.max_model_calls:
            return self._saved(state.evolve(status=OrchestrationStatus.BUDGET_EXHAUSTED))
        node_id = canonical_digest(
            {
                "kind": "proposal",
                "input_digest": state.input_digest,
                "version": state.version,
                "security_scope": state.security_scope.value,
            }
        )
        started = state.evolve(
            status=OrchestrationStatus.PROPOSAL_RUNNING,
            proposal_node_id=node_id,
            model_calls=state.model_calls + 1,
        )
        self._store.save(started)
        try:
            result = self._proposal_node(
                node_id=node_id,
                input_digest=state.input_digest,
                security_scope=state.security_scope,
            )
        except Exception:  # noqa: BLE001 - injected capability failures are data at this boundary
            return self._saved(
                started.evolve(
                    status=OrchestrationStatus.INTERRUPTED,
                    error_code="proposal_exception",
                )
            )
        if not isinstance(result, ProposalNodeResult):
            return self._saved(
                started.evolve(
                    status=OrchestrationStatus.MALFORMED_OUTPUT,
                    error_code="invalid_proposal_result",
                )
            )
        if result.disposition is ProposalDisposition.COMPLETED:
            if started.human_reviews >= started.budgets.max_human_reviews:
                return self._saved(started.evolve(status=OrchestrationStatus.BUDGET_EXHAUSTED))
            return self._saved(
                started.evolve(
                    status=OrchestrationStatus.AWAITING_HUMAN,
                    proposal_output_digest=result.output_digest,
                    human_reviews=started.human_reviews + 1,
                )
            )
        status = {
            ProposalDisposition.PROVIDER_FAILED: OrchestrationStatus.PROVIDER_FAILED,
            ProposalDisposition.MALFORMED_OUTPUT: OrchestrationStatus.MALFORMED_OUTPUT,
            ProposalDisposition.CANCELLED: OrchestrationStatus.CANCELLED,
            ProposalDisposition.BUDGET_EXHAUSTED: OrchestrationStatus.BUDGET_EXHAUSTED,
        }[result.disposition]
        return self._saved(started.evolve(status=status, error_code=result.error_code))

    def _campaign(self, graph_state: _GraphDocument) -> _GraphDocument:
        state = OrchestrationState.from_mapping(graph_state["document"])
        if state.cancellation_requested:
            return self._saved(state.evolve(status=OrchestrationStatus.CANCELLED))
        if state.campaign_runs >= state.budgets.max_campaign_runs:
            return self._saved(state.evolve(status=OrchestrationStatus.BUDGET_EXHAUSTED))
        proposal_digest = cast(str, state.proposal_output_digest)
        node_id = canonical_digest(
            {
                "kind": "campaign",
                "proposal_output_digest": proposal_digest,
                "version": state.version,
                "security_scope": state.security_scope.value,
            }
        )
        started = state.evolve(
            status=OrchestrationStatus.CAMPAIGN_RUNNING,
            campaign_node_id=node_id,
            campaign_runs=state.campaign_runs + 1,
        )
        self._store.save(started)
        try:
            result = self._campaign_node(
                node_id=node_id,
                proposal_output_digest=proposal_digest,
            )
        except Exception:  # noqa: BLE001 - injected capability failures are data at this boundary
            return self._saved(
                started.evolve(
                    status=OrchestrationStatus.INTERRUPTED,
                    error_code="campaign_exception",
                )
            )
        if not isinstance(result, CampaignNodeResult):
            return self._saved(
                started.evolve(
                    status=OrchestrationStatus.CAMPAIGN_FAILED,
                    error_code="invalid_campaign_result",
                )
            )
        if result.disposition is CampaignDisposition.COMPLETED:
            return self._saved(
                started.evolve(
                    status=OrchestrationStatus.COMPLETED,
                    campaign_result_digest=result.result_digest,
                )
            )
        status = {
            CampaignDisposition.FAILED: OrchestrationStatus.CAMPAIGN_FAILED,
            CampaignDisposition.CANCELLED: OrchestrationStatus.CANCELLED,
            CampaignDisposition.BUDGET_EXHAUSTED: OrchestrationStatus.BUDGET_EXHAUSTED,
        }[result.disposition]
        return self._saved(started.evolve(status=status, error_code=result.error_code))

    def _saved(self, state: OrchestrationState) -> _GraphDocument:
        self._store.save(state)
        return {"document": state.to_canonical()}

    def _invoke(self, state: OrchestrationState) -> OrchestrationState:
        result = self._compiled.invoke({"document": state.to_canonical()})
        return OrchestrationState.from_mapping(result["document"])


def _validate_result(success: bool, digest: str | None, error_code: str | None) -> None:
    if success:
        if digest is None or error_code is not None:
            raise ValueError("successful result requires a digest and forbids error_code")
        require_digest(digest, "result digest")
    else:
        if digest is not None or error_code is None:
            raise ValueError("failed result requires error_code and forbids a digest")
        require_identifier(error_code, "error_code")


__all__ = [
    "CampaignDisposition",
    "CampaignNode",
    "CampaignNodeResult",
    "OrchestrationGraph",
    "ProposalDisposition",
    "ProposalNode",
    "ProposalNodeResult",
]
