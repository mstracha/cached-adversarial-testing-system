"""Closed durable state for bounded model-assisted orchestration."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Any, Final

from adversarial_testing.campaign.models import (
    canonical_bytes,
    require_digest,
    require_identifier,
    require_positive_int,
    require_uint64,
)
from adversarial_testing.model.contracts import SecurityScope

ORCHESTRATION_VERSION: Final[str] = "1.0"
MAX_CHECKPOINT_BYTES: Final[int] = 64 * 1024


class OrchestrationStatus(str, Enum):
    CREATED = "created"
    PROPOSAL_RUNNING = "proposal_running"
    AWAITING_HUMAN = "awaiting_human"
    APPROVED = "approved"
    CAMPAIGN_RUNNING = "campaign_running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget_exhausted"
    PROVIDER_FAILED = "provider_failed"
    MALFORMED_OUTPUT = "malformed_output"
    CAMPAIGN_FAILED = "campaign_failed"
    INTERRUPTED = "interrupted"


TERMINAL_STATUSES: Final[frozenset[OrchestrationStatus]] = frozenset(
    {
        OrchestrationStatus.COMPLETED,
        OrchestrationStatus.CANCELLED,
        OrchestrationStatus.BUDGET_EXHAUSTED,
        OrchestrationStatus.PROVIDER_FAILED,
        OrchestrationStatus.MALFORMED_OUTPUT,
        OrchestrationStatus.CAMPAIGN_FAILED,
        OrchestrationStatus.INTERRUPTED,
    }
)


@dataclass(frozen=True, slots=True)
class OrchestrationBudgets:
    max_model_calls: int
    max_campaign_runs: int
    max_human_reviews: int

    def __post_init__(self) -> None:
        require_positive_int(self.max_model_calls, "max_model_calls")
        require_positive_int(self.max_campaign_runs, "max_campaign_runs")
        require_positive_int(self.max_human_reviews, "max_human_reviews")

    def to_canonical(self) -> dict[str, int]:
        return {
            "max_model_calls": self.max_model_calls,
            "max_campaign_runs": self.max_campaign_runs,
            "max_human_reviews": self.max_human_reviews,
        }

    @classmethod
    def from_mapping(cls, value: object) -> OrchestrationBudgets:
        data = _closed_mapping(
            value,
            {"max_model_calls", "max_campaign_runs", "max_human_reviews"},
            "budgets",
        )
        return cls(**data)


@dataclass(frozen=True, slots=True)
class OrchestrationState:
    version: str
    run_id: str
    input_digest: str
    security_scope: SecurityScope
    status: OrchestrationStatus
    budgets: OrchestrationBudgets
    model_calls: int = 0
    campaign_runs: int = 0
    human_reviews: int = 0
    proposal_node_id: str | None = None
    proposal_output_digest: str | None = None
    campaign_node_id: str | None = None
    campaign_result_digest: str | None = None
    error_code: str | None = None
    cancellation_requested: bool = False

    def __post_init__(self) -> None:
        if self.version != ORCHESTRATION_VERSION:
            raise ValueError("unsupported orchestration version")
        require_identifier(self.run_id, "run_id")
        require_digest(self.input_digest, "input_digest")
        if not isinstance(self.security_scope, SecurityScope):
            raise TypeError("security_scope must be a SecurityScope")
        if self.security_scope is not SecurityScope.LOCAL_ONLY:
            raise ValueError("M2 orchestration is restricted to local-only security scope")
        if not isinstance(self.status, OrchestrationStatus):
            raise TypeError("status must be an OrchestrationStatus")
        if not isinstance(self.budgets, OrchestrationBudgets):
            raise TypeError("budgets must be OrchestrationBudgets")
        for counter, label in (
            (self.model_calls, "model_calls"),
            (self.campaign_runs, "campaign_runs"),
            (self.human_reviews, "human_reviews"),
        ):
            require_uint64(counter, label)
        if self.model_calls > self.budgets.max_model_calls:
            raise ValueError("model_calls exceeds its budget")
        if self.campaign_runs > self.budgets.max_campaign_runs:
            raise ValueError("campaign_runs exceeds its budget")
        if self.human_reviews > self.budgets.max_human_reviews:
            raise ValueError("human_reviews exceeds its budget")
        for identifier, label in (
            (self.proposal_node_id, "proposal_node_id"),
            (self.campaign_node_id, "campaign_node_id"),
            (self.error_code, "error_code"),
        ):
            if identifier is not None:
                require_identifier(identifier, label)
        for digest, label in (
            (self.proposal_output_digest, "proposal_output_digest"),
            (self.campaign_result_digest, "campaign_result_digest"),
        ):
            if digest is not None:
                require_digest(digest, label)
        if not isinstance(self.cancellation_requested, bool):
            raise TypeError("cancellation_requested must be bool")
        self._validate_consistency()

    @classmethod
    def create(
        cls,
        *,
        run_id: str,
        input_digest: str,
        budgets: OrchestrationBudgets,
        security_scope: SecurityScope = SecurityScope.LOCAL_ONLY,
    ) -> OrchestrationState:
        return cls(
            version=ORCHESTRATION_VERSION,
            run_id=run_id,
            input_digest=input_digest,
            security_scope=security_scope,
            status=OrchestrationStatus.CREATED,
            budgets=budgets,
        )

    @property
    def terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES

    def evolve(self, **changes: object) -> OrchestrationState:
        return replace(self, **changes)  # type: ignore[arg-type]

    def _validate_consistency(self) -> None:
        if self.proposal_output_digest is not None and self.proposal_node_id is None:
            raise ValueError("proposal output requires a proposal node identity")
        if self.campaign_result_digest is not None and (
            self.campaign_node_id is None or self.proposal_output_digest is None
        ):
            raise ValueError("campaign result requires campaign and proposal identities")
        if self.status is OrchestrationStatus.COMPLETED and self.campaign_result_digest is None:
            raise ValueError("completed state requires a campaign result digest")
        if self.status is OrchestrationStatus.AWAITING_HUMAN and (
            self.proposal_output_digest is None or self.human_reviews == 0
        ):
            raise ValueError("human interruption requires a proposal and charged review")
        if self.status in {
            OrchestrationStatus.APPROVED,
            OrchestrationStatus.CAMPAIGN_RUNNING,
            OrchestrationStatus.COMPLETED,
        } and self.proposal_output_digest is None:
            raise ValueError("post-approval state requires a proposal output digest")
        if self.status is OrchestrationStatus.PROPOSAL_RUNNING and (
            self.proposal_node_id is None or self.model_calls == 0
        ):
            raise ValueError("proposal_running requires a charged proposal node")
        if self.status is OrchestrationStatus.CAMPAIGN_RUNNING and (
            self.campaign_node_id is None or self.campaign_runs == 0
        ):
            raise ValueError("campaign_running requires a charged campaign node")
        if self.status in {
            OrchestrationStatus.PROVIDER_FAILED,
            OrchestrationStatus.MALFORMED_OUTPUT,
            OrchestrationStatus.CAMPAIGN_FAILED,
            OrchestrationStatus.INTERRUPTED,
        } and self.error_code is None:
            raise ValueError("failure state requires an error_code")
        if self.status not in {
            OrchestrationStatus.PROVIDER_FAILED,
            OrchestrationStatus.MALFORMED_OUTPUT,
            OrchestrationStatus.CAMPAIGN_FAILED,
            OrchestrationStatus.INTERRUPTED,
            OrchestrationStatus.CANCELLED,
            OrchestrationStatus.BUDGET_EXHAUSTED,
        } and self.error_code is not None:
            raise ValueError("non-failure state forbids error_code")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "run_id": self.run_id,
            "input_digest": self.input_digest,
            "security_scope": self.security_scope.value,
            "status": self.status.value,
            "budgets": self.budgets.to_canonical(),
            "model_calls": self.model_calls,
            "campaign_runs": self.campaign_runs,
            "human_reviews": self.human_reviews,
            "proposal_node_id": self.proposal_node_id,
            "proposal_output_digest": self.proposal_output_digest,
            "campaign_node_id": self.campaign_node_id,
            "campaign_result_digest": self.campaign_result_digest,
            "error_code": self.error_code,
            "cancellation_requested": self.cancellation_requested,
        }

    @classmethod
    def from_mapping(cls, value: object) -> OrchestrationState:
        fields = {
            "version",
            "run_id",
            "input_digest",
            "security_scope",
            "status",
            "budgets",
            "model_calls",
            "campaign_runs",
            "human_reviews",
            "proposal_node_id",
            "proposal_output_digest",
            "campaign_node_id",
            "campaign_result_digest",
            "error_code",
            "cancellation_requested",
        }
        data = _closed_mapping(value, fields, "orchestration state")
        data["security_scope"] = SecurityScope(data["security_scope"])
        data["status"] = OrchestrationStatus(data["status"])
        data["budgets"] = OrchestrationBudgets.from_mapping(data["budgets"])
        return cls(**data)


class CheckpointError(ValueError):
    """A checkpoint is unsafe, malformed, oversized, or inconsistent."""


class JsonCheckpointStore:
    """Confined, atomic, closed-JSON checkpoint storage.

    Only a validated :class:`OrchestrationState` is loaded. No pickle, import hook,
    object constructor, or attacker-selected path participates in deserialization.
    """

    def __init__(self, root: Path) -> None:
        if not isinstance(root, Path):
            raise TypeError("root must be a Path")
        root.mkdir(parents=True, exist_ok=True)
        self._root = root.resolve()

    def _path(self, run_id: str) -> Path:
        require_identifier(run_id, "run_id")
        candidate = (self._root / f"{run_id}.json").resolve()
        if candidate.parent != self._root:
            raise CheckpointError("checkpoint path escapes its configured root")
        return candidate

    def save(self, state: OrchestrationState) -> None:
        if not isinstance(state, OrchestrationState):
            raise TypeError("state must be OrchestrationState")
        payload = canonical_bytes(state.to_canonical())
        if len(payload) > MAX_CHECKPOINT_BYTES:
            raise CheckpointError("checkpoint exceeds its byte budget")
        path = self._path(state.run_id)
        temporary = path.with_suffix(".json.tmp")
        if path.is_symlink() or temporary.is_symlink():
            raise CheckpointError("checkpoint path contains a symlink")
        temporary.write_bytes(payload)
        temporary.replace(path)

    def create(self, state: OrchestrationState) -> None:
        """Create a new run without overwriting an existing identity."""
        if not isinstance(state, OrchestrationState):
            raise TypeError("state must be OrchestrationState")
        payload = canonical_bytes(state.to_canonical())
        if len(payload) > MAX_CHECKPOINT_BYTES:
            raise CheckpointError("checkpoint exceeds its byte budget")
        path = self._path(state.run_id)
        if path.is_symlink():
            raise CheckpointError("checkpoint path contains a symlink")
        try:
            with path.open("xb") as stream:
                stream.write(payload)
        except FileExistsError as exc:
            raise CheckpointError("checkpoint identity already exists") from exc

    def load(self, run_id: str) -> OrchestrationState:
        path = self._path(run_id)
        if path.is_symlink():
            raise CheckpointError("checkpoint path contains a symlink")
        try:
            payload = path.read_bytes()
        except OSError as exc:
            raise CheckpointError("checkpoint is unavailable") from exc
        if not payload or len(payload) > MAX_CHECKPOINT_BYTES:
            raise CheckpointError("checkpoint has an invalid byte length")
        try:
            decoded = json.loads(payload, object_pairs_hook=_reject_duplicate_keys)
        except (UnicodeDecodeError, json.JSONDecodeError, CheckpointError) as exc:
            raise CheckpointError("checkpoint is not closed canonical JSON") from exc
        try:
            state = OrchestrationState.from_mapping(decoded)
        except (TypeError, ValueError, KeyError) as exc:
            raise CheckpointError("checkpoint state is invalid") from exc
        if canonical_bytes(state.to_canonical()) != payload:
            raise CheckpointError("checkpoint is not in canonical form")
        return state


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise CheckpointError("checkpoint contains a duplicate member")
        result[key] = value
    return result


def _closed_mapping(value: object, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{label} must be an object")
    keys = set(value)
    if keys != fields:
        missing = sorted(fields - keys)
        unknown = sorted(str(key) for key in keys - fields)
        raise ValueError(f"{label} has missing={missing!r} unknown={unknown!r}")
    if any(not isinstance(key, str) for key in value):
        raise TypeError(f"{label} keys must be strings")
    return dict(value)


__all__ = [
    "MAX_CHECKPOINT_BYTES",
    "ORCHESTRATION_VERSION",
    "TERMINAL_STATUSES",
    "CheckpointError",
    "JsonCheckpointStore",
    "OrchestrationBudgets",
    "OrchestrationState",
    "OrchestrationStatus",
]
