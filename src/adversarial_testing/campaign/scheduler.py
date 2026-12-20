"""Bounded, stable campaign scheduling.

The scheduler is a pure function of its inputs: it never reads a clock, generates an identifier,
or performs I/O. Ordering is a total order over ``(priority, estimated steps descending, estimated
artifact bytes descending, case_digest, case_id, declaration index)``, so a permutation of the
input collection yields a byte-identical plan and the largest declared workload is admitted first
under a resource ceiling.

Budget admission is charged in that same order, which makes the plan itself the proof that the
case, step, elapsed, and artifact-byte ceilings are respected before a single case runs.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from .models import (
    AttackCase,
    Campaign,
    StopReason,
    canonical_digest,
    require_digest,
    require_nonneg_int,
    require_uint64,
)

__all__ = [
    "ARTIFACT_BYTES_ESTIMATE_KEY",
    "STEPS_ESTIMATE_KEY",
    "CasePlan",
    "Plan",
    "build_plan",
]

STEPS_ESTIMATE_KEY: Final[str] = "steps_estimate"
ARTIFACT_BYTES_ESTIMATE_KEY: Final[str] = "artifact_bytes_estimate"


@dataclass(frozen=True, slots=True)
class CasePlan:
    """One scheduled case: its position, ordering inputs, and admission decision."""

    ordinal: int
    case_digest: str
    case_id: str
    priority: int
    estimated_steps: int
    estimated_artifact_bytes: int
    runnable: bool
    reason: StopReason

    def to_canonical(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "case_digest": self.case_digest,
            "case_id": self.case_id,
            "priority": self.priority,
            "estimated_steps": self.estimated_steps,
            "estimated_artifact_bytes": self.estimated_artifact_bytes,
            "runnable": self.runnable,
            "reason": self.reason.value,
        }


@dataclass(frozen=True, slots=True)
class Plan:
    """A bounded schedule for one campaign, in the order the kernel must execute it."""

    campaign_digest: str
    entries: tuple[CasePlan, ...]
    cases_charged: int
    steps_charged: int
    artifact_bytes_charged: int

    @property
    def runnable(self) -> tuple[CasePlan, ...]:
        return tuple(entry for entry in self.entries if entry.runnable)

    @property
    def skipped(self) -> tuple[CasePlan, ...]:
        return tuple(entry for entry in self.entries if not entry.runnable)

    @property
    def is_exhausted(self) -> bool:
        return not any(entry.runnable for entry in self.entries)

    def digest(self) -> str:
        return canonical_digest([entry.to_canonical() for entry in self.entries])

    def to_canonical(self) -> dict[str, Any]:
        return {
            "campaign_digest": self.campaign_digest,
            "entries": [entry.to_canonical() for entry in self.entries],
            "cases_charged": self.cases_charged,
            "steps_charged": self.steps_charged,
            "artifact_bytes_charged": self.artifact_bytes_charged,
        }


def _estimate(case: AttackCase, key: str) -> int:
    value = case.payload_map().get(key, 1)
    if value is None:
        return 1
    require_nonneg_int(value, f"{case.case_id}:{key}")
    assert isinstance(value, int)
    return value


def _priority_map(
    priorities: Mapping[str, int] | None,
) -> dict[str, int]:
    validated: dict[str, int] = {}
    for digest, priority in dict(priorities or {}).items():
        require_digest(digest, "priorities key")
        require_uint64(priority, f"priority for {digest}")
        validated[digest] = int(priority)
    return validated


def _ordered_selection(
    campaign: Campaign,
    cases: Sequence[AttackCase],
    priority_map: Mapping[str, int],
) -> tuple[tuple[AttackCase, int, int], ...]:
    index_by_digest: dict[str, int] = {}
    for index, case in enumerate(cases):
        if case.digest in index_by_digest:
            raise ValueError(f"duplicate attack case digest in inputs: {case.digest}")
        index_by_digest[case.digest] = index
    missing = [digest for digest in campaign.case_digests if digest not in index_by_digest]
    if missing:
        raise ValueError(f"campaign references unselected attack case digests: {missing}")
    selected = [index_by_digest[digest] for digest in campaign.case_digests]

    def sort_key(index: int) -> tuple[int, int, int, str, str, int]:
        case = cases[index]
        steps = _estimate(case, STEPS_ESTIMATE_KEY)
        artifact_bytes = _estimate(case, ARTIFACT_BYTES_ESTIMATE_KEY)
        return (
            priority_map.get(case.digest, 0),
            -steps,
            -artifact_bytes,
            case.digest,
            case.case_id,
            index,
        )

    ordered = []
    for index in sorted(selected, key=sort_key):
        case = cases[index]
        ordered.append(
            (
                case,
                _estimate(case, STEPS_ESTIMATE_KEY),
                _estimate(case, ARTIFACT_BYTES_ESTIMATE_KEY),
            )
        )
    return tuple(ordered)


def build_plan(
    campaign: Campaign,
    cases: Sequence[AttackCase],
    *,
    priorities: Mapping[str, int] | None = None,
    elapsed_ms: int = 0,
) -> Plan:
    """Build the bounded execution plan for ``campaign``.

    ``elapsed_ms`` is the caller-supplied elapsed time already consumed by the campaign; once it
    reaches the elapsed ceiling every remaining entry is admitted as skipped for
    ``StopReason.ELAPSED_BUDGET``.
    """
    if not isinstance(campaign, Campaign):
        raise TypeError("campaign must be a Campaign instance")
    require_uint64(elapsed_ms, "elapsed_ms")
    budgets = campaign.budgets
    priority_map = _priority_map(priorities)
    ordered = _ordered_selection(campaign, cases, priority_map)

    entries: list[CasePlan] = []
    cases_charged = 0
    steps_charged = 0
    bytes_charged = 0
    for ordinal, (case, steps, artifact_bytes) in enumerate(ordered):
        if elapsed_ms >= budgets.max_elapsed_ms:
            reason = StopReason.ELAPSED_BUDGET
        elif cases_charged + 1 > budgets.max_cases:
            reason = StopReason.CASE_BUDGET
        elif steps_charged + steps > budgets.max_steps:
            reason = StopReason.STEP_BUDGET
        elif bytes_charged + artifact_bytes > budgets.max_artifact_bytes:
            reason = StopReason.ARTIFACT_BYTE_BUDGET
        else:
            reason = StopReason.NONE
            cases_charged += 1
            steps_charged += steps
            bytes_charged += artifact_bytes
        entries.append(
            CasePlan(
                ordinal=ordinal,
                case_digest=case.digest,
                case_id=case.case_id,
                priority=priority_map.get(case.digest, 0),
                estimated_steps=steps,
                estimated_artifact_bytes=artifact_bytes,
                runnable=reason is StopReason.NONE,
                reason=reason,
            )
        )
    return Plan(
        campaign_digest=campaign.digest(),
        entries=tuple(entries),
        cases_charged=cases_charged,
        steps_charged=steps_charged,
        artifact_bytes_charged=bytes_charged,
    )
