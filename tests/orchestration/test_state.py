from __future__ import annotations

import json
from pathlib import Path

import pytest

from adversarial_testing.campaign.models import canonical_digest
from adversarial_testing.model.contracts import SecurityScope
from adversarial_testing.orchestration import (
    CheckpointError,
    JsonCheckpointStore,
    OrchestrationBudgets,
    OrchestrationState,
    OrchestrationStatus,
)

DIGEST = canonical_digest({"input": "fixture"})


def state() -> OrchestrationState:
    return OrchestrationState.create(
        run_id="run-1",
        input_digest=DIGEST,
        budgets=OrchestrationBudgets(2, 1, 1),
    )


def test_state_round_trip_is_closed_and_deterministic() -> None:
    original = state()
    restored = OrchestrationState.from_mapping(original.to_canonical())
    assert restored == original
    assert restored.security_scope is SecurityScope.LOCAL_ONLY


@pytest.mark.parametrize(
    "scope",
    [SecurityScope.PUBLIC_SANITIZED, SecurityScope.PROHIBITED_EXTERNAL],
)
def test_m2_state_cannot_broaden_local_only_scope(scope: SecurityScope) -> None:
    with pytest.raises(ValueError, match="local-only"):
        OrchestrationState.create(
            run_id="run-1",
            input_digest=DIGEST,
            budgets=OrchestrationBudgets(1, 1, 1),
            security_scope=scope,
        )


@pytest.mark.parametrize("field", ["max_model_calls", "max_campaign_runs", "max_human_reviews"])
def test_budget_requires_positive_integer(field: str) -> None:
    values = {"max_model_calls": 1, "max_campaign_runs": 1, "max_human_reviews": 1}
    values[field] = 0
    with pytest.raises(ValueError):
        OrchestrationBudgets(**values)


def test_state_rejects_unknown_and_missing_members() -> None:
    document = state().to_canonical()
    with pytest.raises(ValueError):
        OrchestrationState.from_mapping({**document, "authority": "accept-finding"})
    document.pop("status")
    with pytest.raises(ValueError):
        OrchestrationState.from_mapping(document)


def test_completed_state_requires_campaign_digest() -> None:
    with pytest.raises(ValueError, match="campaign result"):
        state().evolve(status=OrchestrationStatus.COMPLETED)


@pytest.mark.parametrize(
    "status",
    [
        OrchestrationStatus.APPROVED,
        OrchestrationStatus.CAMPAIGN_RUNNING,
    ],
)
def test_post_approval_state_requires_bound_proposal(
    status: OrchestrationStatus,
) -> None:
    with pytest.raises(ValueError, match="proposal output"):
        state().evolve(status=status)


def test_store_round_trip_is_canonical_json(tmp_path: Path) -> None:
    store = JsonCheckpointStore(tmp_path)
    original = state()
    store.save(original)
    path = tmp_path / "run-1.json"
    assert path.read_bytes().startswith(b'{"budgets"')
    assert store.load("run-1") == original


def test_store_create_refuses_to_overwrite_run_identity(tmp_path: Path) -> None:
    store = JsonCheckpointStore(tmp_path)
    store.create(state())
    with pytest.raises(CheckpointError, match="already exists"):
        store.create(state())


def test_store_rejects_noncanonical_duplicate_and_executable_payloads(tmp_path: Path) -> None:
    store = JsonCheckpointStore(tmp_path)
    store.save(state())
    path = tmp_path / "run-1.json"

    path.write_text(json.dumps(state().to_canonical(), indent=2), encoding="utf-8")
    with pytest.raises(CheckpointError, match="canonical"):
        store.load("run-1")

    path.write_text('{"version":"1.0","version":"1.0"}', encoding="utf-8")
    with pytest.raises(CheckpointError):
        store.load("run-1")

    path.write_bytes(b"cos\nsystem\n(S'echo unsafe'\ntR.")
    with pytest.raises(CheckpointError):
        store.load("run-1")


@pytest.mark.parametrize("run_id", ["../escape", "a/b", "C:escape", ""])
def test_store_rejects_unsafe_checkpoint_identity(tmp_path: Path, run_id: str) -> None:
    store = JsonCheckpointStore(tmp_path)
    with pytest.raises((ValueError, CheckpointError)):
        store.load(run_id)


def test_store_rejects_oversized_checkpoint(tmp_path: Path) -> None:
    store = JsonCheckpointStore(tmp_path)
    (tmp_path / "run-1.json").write_bytes(b"{" + b" " * (65 * 1024) + b"}")
    with pytest.raises(CheckpointError, match="byte length"):
        store.load("run-1")
