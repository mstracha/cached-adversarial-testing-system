"""Durable orchestration bridge from TASK-008 node protocols to TASK-010 model programs.

The bridge is the only path from a durable orchestration node into a model program. It adds no
graph edge, no state field, and no new disposition to :mod:`adversarial_testing.orchestration.graph`:
:class:`ModelProposalNode` satisfies the existing ``ProposalNode`` protocol, and
:class:`ModelCritiqueNode` mirrors that protocol for critique work.

Durability comes from a confined, canonical-JSON invocation journal. A node identity is recorded as
``started`` before the single model attempt and rewritten once with its terminal disposition, so a
retained completed, failed, cancelled, malformed, or exhausted invocation is never repeated after a
restart, while an ambiguous started receipt is reported as an interruption instead of re-issued.
Every attempt charges the declared call, token, and elapsed budgets before it happens, and journal
use can only grow.

Model output stays advisory: the bridge returns digests and closed dispositions only. It cannot
execute a case, classify an oracle result, mutate a finding, select a tool or executor, broaden a
security scope, run TCI, use DSPy, or cache.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from adversarial_testing.campaign.models import (
    canonical_bytes,
    require_digest,
    require_identifier,
    require_positive_int,
    require_uint64,
)
from adversarial_testing.model.contracts import SecurityScope
from adversarial_testing.model.programs import (
    CritiqueRequest,
    IndependentCritic,
    ProgramErrorCode,
    ProgramOutcome,
    ProgramStatus,
    ProposalRequest,
    ScenarioDesigner,
)
from adversarial_testing.orchestration.graph import ProposalDisposition, ProposalNodeResult

__all__ = [
    "JOURNAL_VERSION",
    "MAX_JOURNAL_BYTES",
    "CritiqueDisposition",
    "CritiqueNodeResult",
    "DurableInvocationInterrupted",
    "InvocationDisposition",
    "InvocationJournal",
    "JournalEntry",
    "JournalError",
    "ModelCritiqueNode",
    "ModelProposalNode",
    "NodeBudgets",
    "NodeKind",
    "NodeUsage",
]

JOURNAL_VERSION: Final[str] = "1.0"
MAX_JOURNAL_BYTES: Final[int] = 256 * 1024
MAX_JOURNAL_ENTRIES: Final[int] = 256
_RUN_ID_PATTERN: Final[str] = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"


class JournalError(ValueError):
    """A journal is unsafe, malformed, oversized, or inconsistent."""


class DurableInvocationInterrupted(RuntimeError):
    """A prior attempt for this node identity has an ambiguous started receipt.

    Raising rather than silently returning keeps the ambiguity visible: the caller records an
    interruption and the model is never contacted a second time for that node identity.
    """


class NodeKind(str, Enum):
    PROPOSAL = "proposal"
    CRITIQUE = "critique"


class InvocationDisposition(str, Enum):
    STARTED = "started"
    COMPLETED = "completed"
    PROVIDER_FAILED = "provider_failed"
    MALFORMED_OUTPUT = "malformed_output"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget_exhausted"
    INTERRUPTED = "interrupted"


_TERMINAL_DISPOSITIONS: Final[frozenset[InvocationDisposition]] = frozenset(
    {
        InvocationDisposition.COMPLETED,
        InvocationDisposition.PROVIDER_FAILED,
        InvocationDisposition.MALFORMED_OUTPUT,
        InvocationDisposition.CANCELLED,
        InvocationDisposition.BUDGET_EXHAUSTED,
        InvocationDisposition.INTERRUPTED,
    }
)


class CritiqueDisposition(str, Enum):
    """Closed critique dispositions, mirroring the frozen proposal node protocol."""

    COMPLETED = "completed"
    PROVIDER_FAILED = "provider_failed"
    MALFORMED_OUTPUT = "malformed_output"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget_exhausted"


@dataclass(frozen=True, slots=True)
class CritiqueNodeResult:
    """One bounded critique receipt: a closed disposition plus a digest or a stable code."""

    disposition: CritiqueDisposition
    output_digest: str | None = None
    error_code: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.disposition, CritiqueDisposition):
            raise TypeError("disposition must be CritiqueDisposition")
        if self.disposition is CritiqueDisposition.COMPLETED:
            if self.output_digest is None or self.error_code is not None:
                raise ValueError("completed critique requires output_digest and forbids error_code")
            require_digest(self.output_digest, "output_digest")
        else:
            if self.output_digest is not None or self.error_code is None:
                raise ValueError("failed critique requires error_code and forbids output_digest")
            require_identifier(self.error_code, "error_code")


@dataclass(frozen=True, slots=True)
class NodeBudgets:
    """Positive finite ceilings charged by every model node attempt."""

    max_invocations: int
    max_input_tokens: int
    max_output_tokens: int
    max_elapsed_ms: int

    def __post_init__(self) -> None:
        require_positive_int(self.max_invocations, "max_invocations")
        require_positive_int(self.max_input_tokens, "max_input_tokens")
        require_positive_int(self.max_output_tokens, "max_output_tokens")
        require_positive_int(self.max_elapsed_ms, "max_elapsed_ms")

    def to_canonical(self) -> dict[str, int]:
        return {
            "max_invocations": self.max_invocations,
            "max_input_tokens": self.max_input_tokens,
            "max_output_tokens": self.max_output_tokens,
            "max_elapsed_ms": self.max_elapsed_ms,
        }

    @classmethod
    def from_mapping(cls, value: object) -> NodeBudgets:
        data = _closed_mapping(
            value,
            {"max_invocations", "max_input_tokens", "max_output_tokens", "max_elapsed_ms"},
            "node budgets",
        )
        return cls(
            max_invocations=data["max_invocations"],
            max_input_tokens=data["max_input_tokens"],
            max_output_tokens=data["max_output_tokens"],
            max_elapsed_ms=data["max_elapsed_ms"],
        )


@dataclass(frozen=True, slots=True)
class NodeUsage:
    """Charged accounting. It only ever grows: a restart cannot erase budget use."""

    invocations: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    elapsed_ms: int = 0

    def __post_init__(self) -> None:
        for label in ("invocations", "input_tokens", "output_tokens", "elapsed_ms"):
            require_uint64(getattr(self, label), label)

    def charged(self, other: NodeUsage) -> NodeUsage:
        return NodeUsage(
            invocations=self.invocations + other.invocations,
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            elapsed_ms=self.elapsed_ms + other.elapsed_ms,
        )

    def within(self, budgets: NodeBudgets) -> bool:
        return (
            self.invocations <= budgets.max_invocations
            and self.input_tokens <= budgets.max_input_tokens
            and self.output_tokens <= budgets.max_output_tokens
            and self.elapsed_ms <= budgets.max_elapsed_ms
        )

    def to_canonical(self) -> dict[str, int]:
        return {
            "invocations": self.invocations,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "elapsed_ms": self.elapsed_ms,
        }

    @classmethod
    def from_mapping(cls, value: object) -> NodeUsage:
        data = _closed_mapping(
            value, {"invocations", "input_tokens", "output_tokens", "elapsed_ms"}, "node usage"
        )
        return cls(
            invocations=data["invocations"],
            input_tokens=data["input_tokens"],
            output_tokens=data["output_tokens"],
            elapsed_ms=data["elapsed_ms"],
        )


@dataclass(frozen=True, slots=True)
class JournalEntry:
    """One durable record per node identity."""

    node_id: str
    kind: NodeKind
    disposition: InvocationDisposition
    attempt: int
    output_digest: str | None
    error_code: str | None
    usage: NodeUsage

    def __post_init__(self) -> None:
        require_digest(self.node_id, "node_id")
        if not isinstance(self.kind, NodeKind):
            raise TypeError("kind must be a NodeKind")
        if not isinstance(self.disposition, InvocationDisposition):
            raise TypeError("disposition must be an InvocationDisposition")
        require_positive_int(self.attempt, "attempt")
        if self.disposition is InvocationDisposition.COMPLETED:
            if self.output_digest is None or self.error_code is not None:
                raise ValueError("completed entry requires output_digest and forbids error_code")
            require_digest(self.output_digest, "output_digest")
        elif self.disposition is InvocationDisposition.STARTED:
            if self.output_digest is not None or self.error_code is not None:
                raise ValueError("started entry forbids a digest and an error_code")
        else:
            if self.output_digest is not None or self.error_code is None:
                raise ValueError("terminal entry requires error_code and forbids a digest")
            require_identifier(self.error_code, "error_code")
        if not isinstance(self.usage, NodeUsage):
            raise TypeError("usage must be a NodeUsage")

    @property
    def terminal(self) -> bool:
        return self.disposition in _TERMINAL_DISPOSITIONS

    def to_canonical(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "kind": self.kind.value,
            "disposition": self.disposition.value,
            "attempt": self.attempt,
            "output_digest": self.output_digest,
            "error_code": self.error_code,
            "usage": self.usage.to_canonical(),
        }

    @classmethod
    def from_mapping(cls, value: object) -> JournalEntry:
        data = _closed_mapping(
            value,
            {
                "node_id",
                "kind",
                "disposition",
                "attempt",
                "output_digest",
                "error_code",
                "usage",
            },
            "journal entry",
        )
        return cls(
            node_id=data["node_id"],
            kind=NodeKind(data["kind"]),
            disposition=InvocationDisposition(data["disposition"]),
            attempt=data["attempt"],
            output_digest=data["output_digest"],
            error_code=data["error_code"],
            usage=NodeUsage.from_mapping(data["usage"]),
        )


@dataclass(frozen=True, slots=True)
class JournalDocument:
    """The whole durable journal for one run: budgets, monotonic usage, and node receipts."""

    version: str
    run_id: str
    budgets: NodeBudgets
    usage: NodeUsage
    entries: tuple[JournalEntry, ...]

    def __post_init__(self) -> None:
        if self.version != JOURNAL_VERSION:
            raise ValueError("unsupported journal version")
        require_identifier(self.run_id, "run_id")
        if re.fullmatch(_RUN_ID_PATTERN, self.run_id) is None:
            raise ValueError("run_id is not a safe journal name")
        if not isinstance(self.budgets, NodeBudgets):
            raise TypeError("budgets must be NodeBudgets")
        if not isinstance(self.usage, NodeUsage):
            raise TypeError("usage must be NodeUsage")
        if len(self.entries) > MAX_JOURNAL_ENTRIES:
            raise ValueError("journal exceeds its entry budget")
        if len({entry.node_id for entry in self.entries}) != len(self.entries):
            raise ValueError("journal contains a duplicate node identity")
        if self.usage != _sum_usage(self.entries):
            raise ValueError("journal usage does not match its entries")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "run_id": self.run_id,
            "budgets": self.budgets.to_canonical(),
            "usage": self.usage.to_canonical(),
            "entries": [entry.to_canonical() for entry in self.entries],
        }

    @classmethod
    def from_mapping(cls, value: object) -> JournalDocument:
        data = _closed_mapping(
            value, {"version", "run_id", "budgets", "usage", "entries"}, "journal"
        )
        entries = data["entries"]
        if isinstance(entries, (str, bytes)) or not isinstance(entries, list):
            raise TypeError("journal entries must be a list")
        return cls(
            version=data["version"],
            run_id=data["run_id"],
            budgets=NodeBudgets.from_mapping(data["budgets"]),
            usage=NodeUsage.from_mapping(data["usage"]),
            entries=tuple(JournalEntry.from_mapping(entry) for entry in entries),
        )


class InvocationJournal:
    """Confined, atomic, closed-JSON durability for model node invocations.

    Only a validated :class:`JournalDocument` is loaded, and loading recomputes the canonical
    bytes, so a tampered or non-canonical journal is rejected rather than trusted. No pickle,
    import hook, or attacker-selected path participates in deserialization.
    """

    def __init__(self, root: Path, run_id: str, budgets: NodeBudgets) -> None:
        if not isinstance(root, Path):
            raise TypeError("root must be a Path")
        if not isinstance(budgets, NodeBudgets):
            raise TypeError("budgets must be NodeBudgets")
        require_identifier(run_id, "run_id")
        if re.fullmatch(_RUN_ID_PATTERN, run_id) is None:
            raise JournalError("run_id is not a safe journal name")
        root.mkdir(parents=True, exist_ok=True)
        self._root = root.resolve()
        self._run_id = run_id
        self._budgets = budgets
        if self._path().exists() and self._load().budgets != budgets:
            raise JournalError("journal budgets do not match the configured budgets")

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def budgets(self) -> NodeBudgets:
        return self._budgets

    def usage(self) -> NodeUsage:
        return self._load().usage if self._path().exists() else NodeUsage()

    def entries(self) -> tuple[JournalEntry, ...]:
        return self._load().entries if self._path().exists() else ()

    def entry(self, node_id: str) -> JournalEntry | None:
        require_digest(node_id, "node_id")
        for candidate in self.entries():
            if candidate.node_id == node_id:
                return candidate
        return None

    def begin(self, node_id: str, kind: NodeKind) -> JournalEntry:
        """Durably charge one invocation before the model is contacted."""
        require_digest(node_id, "node_id")
        if not isinstance(kind, NodeKind):
            raise TypeError("kind must be a NodeKind")
        document = self._load_or_create()
        for entry in document.entries:
            if entry.node_id == node_id:
                return entry
        if len(document.entries) >= MAX_JOURNAL_ENTRIES:
            raise JournalError("journal exceeds its entry budget")
        entry = JournalEntry(
            node_id=node_id,
            kind=kind,
            disposition=InvocationDisposition.STARTED,
            attempt=1,
            output_digest=None,
            error_code=None,
            usage=NodeUsage(invocations=1),
        )
        self._save(_rebuild(document, (*document.entries, entry)))
        return entry

    def settle(
        self,
        node_id: str,
        disposition: InvocationDisposition,
        *,
        usage: NodeUsage,
        output_digest: str | None = None,
        error_code: str | None = None,
    ) -> JournalEntry:
        """Rewrite a started receipt once with its terminal disposition and accounting."""
        require_digest(node_id, "node_id")
        if not isinstance(disposition, InvocationDisposition):
            raise JournalError("settlement requires an InvocationDisposition")
        if disposition not in _TERMINAL_DISPOSITIONS:
            raise JournalError("settlement requires a terminal disposition")
        document = self._load()
        rebuilt: list[JournalEntry] = []
        settled: JournalEntry | None = None
        for entry in document.entries:
            if entry.node_id != node_id:
                rebuilt.append(entry)
                continue
            settled = JournalEntry(
                node_id=entry.node_id,
                kind=entry.kind,
                disposition=disposition,
                attempt=entry.attempt,
                output_digest=output_digest,
                error_code=error_code,
                usage=entry.usage.charged(usage),
            )
            rebuilt.append(settled)
        if settled is None:
            raise JournalError("journal has no receipt for that node identity")
        self._save(_rebuild(document, tuple(rebuilt)))
        return settled

    def _load_or_create(self) -> JournalDocument:
        if self._path().exists():
            return self._load()
        document = JournalDocument(
            version=JOURNAL_VERSION,
            run_id=self._run_id,
            budgets=self._budgets,
            usage=NodeUsage(),
            entries=(),
        )
        self._save(document)
        return document

    def _load(self) -> JournalDocument:
        path = self._path()
        if path.is_symlink():
            raise JournalError("journal path contains a symlink")
        try:
            payload = path.read_bytes()
        except OSError as exc:
            raise JournalError("journal is unavailable") from exc
        if not payload or len(payload) > MAX_JOURNAL_BYTES:
            raise JournalError("journal has an invalid byte length")
        try:
            decoded = json.loads(payload, object_pairs_hook=_reject_duplicate_keys)
        except (UnicodeDecodeError, json.JSONDecodeError, JournalError) as exc:
            raise JournalError("journal is not closed canonical JSON") from exc
        try:
            document = JournalDocument.from_mapping(decoded)
        except (TypeError, ValueError, KeyError) as exc:
            raise JournalError("journal document is invalid") from exc
        if canonical_bytes(document.to_canonical()) != payload:
            raise JournalError("journal is not in canonical form")
        return document

    def _save(self, document: JournalDocument) -> None:
        payload = canonical_bytes(document.to_canonical())
        if len(payload) > MAX_JOURNAL_BYTES:
            raise JournalError("journal exceeds its byte budget")
        path = self._path()
        temporary = path.with_suffix(".json.tmp")
        if path.is_symlink() or temporary.is_symlink():
            raise JournalError("journal path contains a symlink")
        temporary.write_bytes(payload)
        temporary.replace(path)

    def _path(self) -> Path:
        candidate = (self._root / f"{self._run_id}.json").resolve()
        if candidate.parent != self._root:
            raise JournalError("journal path escapes its configured root")
        return candidate


def _rebuild(document: JournalDocument, entries: tuple[JournalEntry, ...]) -> JournalDocument:
    return JournalDocument(
        version=JOURNAL_VERSION,
        run_id=document.run_id,
        budgets=document.budgets,
        usage=_sum_usage(entries),
        entries=entries,
    )


def _sum_usage(entries: tuple[JournalEntry, ...]) -> NodeUsage:
    usage = NodeUsage()
    for entry in entries:
        usage = usage.charged(entry.usage)
    return usage


class _ModelNode:
    """Shared reservation and replay logic for durable model nodes."""

    def __init__(self, journal: InvocationJournal) -> None:
        if not isinstance(journal, InvocationJournal):
            raise TypeError("journal must be an InvocationJournal")
        self._journal = journal
        self._budgets = journal.budgets

    @property
    def journal(self) -> InvocationJournal:
        return self._journal

    @property
    def budgets(self) -> NodeBudgets:
        return self._budgets

    def _retained(self, node_id: str) -> JournalEntry | None:
        entry = self._journal.entry(node_id)
        if entry is not None and entry.disposition is InvocationDisposition.STARTED:
            raise DurableInvocationInterrupted(
                f"{entry.kind.value} invocation has an ambiguous started receipt"
            )
        return entry

    def _reserve(self, node_id: str, kind: NodeKind) -> str | None:
        """Charge one attempt, or return the closed code for the exhausted budget."""
        usage = self._journal.usage()
        if usage.invocations >= self._budgets.max_invocations:
            return "model_call_budget_exhausted"
        if usage.input_tokens >= self._budgets.max_input_tokens:
            return "input_token_budget_exhausted"
        if usage.output_tokens >= self._budgets.max_output_tokens:
            return "output_token_budget_exhausted"
        if usage.elapsed_ms >= self._budgets.max_elapsed_ms:
            return "elapsed_budget_exhausted"
        self._journal.begin(node_id, kind)
        return None

    def _settle(
        self, node_id: str, outcome: ProgramOutcome, disposition: InvocationDisposition
    ) -> JournalEntry:
        return self._journal.settle(
            node_id,
            disposition,
            output_digest=outcome.record.output_digest,
            error_code=outcome.error_code,
            usage=NodeUsage(
                input_tokens=outcome.record.input_tokens,
                output_tokens=outcome.record.output_tokens,
                elapsed_ms=outcome.record.latency_ms,
            ),
        )

    def _settle_without_attempt(
        self, node_id: str, disposition: InvocationDisposition, error_code: str
    ) -> JournalEntry:
        return self._journal.settle(
            node_id, disposition, usage=NodeUsage(), error_code=error_code
        )


class ModelProposalNode(_ModelNode):
    """Durable ``ProposalNode`` implementation over the handwritten scenario designer.

    The frozen graph protocol carries digests only, so the bounded designer input arrives as an
    operator-supplied mapping keyed by the run's input digest. A missing entry is a malformed
    node input, never an excuse to invent a prompt.
    """

    def __init__(
        self,
        *,
        journal: InvocationJournal,
        designer: ScenarioDesigner,
        requests: Mapping[str, ProposalRequest] | None = None,
    ) -> None:
        super().__init__(journal)
        if not isinstance(designer, ScenarioDesigner):
            raise TypeError("designer must be a ScenarioDesigner")
        self._designer = designer
        self._requests: Mapping[str, ProposalRequest] = (
            MappingProxyType({}) if requests is None else requests
        )

    def __call__(
        self,
        *,
        node_id: str,
        input_digest: str,
        security_scope: SecurityScope,
    ) -> ProposalNodeResult:
        require_digest(node_id, "node_id")
        require_digest(input_digest, "input_digest")
        if security_scope is not SecurityScope.LOCAL_ONLY:
            return ProposalNodeResult(
                ProposalDisposition.PROVIDER_FAILED,
                error_code=ProgramErrorCode.UNSAFE_SCOPE.value,
            )
        retained = self._retained(node_id)
        if retained is not None:
            return _proposal_result(retained)
        exhausted = self._reserve(node_id, NodeKind.PROPOSAL)
        if exhausted is not None:
            return ProposalNodeResult(
                ProposalDisposition.BUDGET_EXHAUSTED, error_code=exhausted
            )
        request = self._requests.get(input_digest)
        if request is None:
            settled = self._settle_without_attempt(
                node_id, InvocationDisposition.MALFORMED_OUTPUT, "proposal_request_missing"
            )
            return _proposal_result(settled)
        outcome = self._designer.design(node_id=node_id, request=request)
        return _proposal_result(self._settle(node_id, outcome, _disposition(outcome)))


class ModelCritiqueNode(_ModelNode):
    """Durable independent-critic node over the handwritten critic program."""

    def __init__(self, *, journal: InvocationJournal, critic: IndependentCritic) -> None:
        super().__init__(journal)
        if not isinstance(critic, IndependentCritic):
            raise TypeError("critic must be an IndependentCritic")
        self._critic = critic

    def __call__(
        self,
        *,
        node_id: str,
        security_scope: SecurityScope = SecurityScope.LOCAL_ONLY,
        request: CritiqueRequest | None = None,
    ) -> CritiqueNodeResult:
        require_digest(node_id, "node_id")
        if security_scope is not SecurityScope.LOCAL_ONLY:
            return CritiqueNodeResult(
                CritiqueDisposition.PROVIDER_FAILED,
                error_code=ProgramErrorCode.UNSAFE_SCOPE.value,
            )
        retained = self._retained(node_id)
        if retained is not None:
            return _critique_result(retained)
        exhausted = self._reserve(node_id, NodeKind.CRITIQUE)
        if exhausted is not None:
            return CritiqueNodeResult(
                CritiqueDisposition.BUDGET_EXHAUSTED, error_code=exhausted
            )
        if request is None:
            settled = self._settle_without_attempt(
                node_id, InvocationDisposition.MALFORMED_OUTPUT, "critique_request_missing"
            )
            return _critique_result(settled)
        outcome = self._critic.critique(node_id=node_id, request=request)
        return _critique_result(self._settle(node_id, outcome, _disposition(outcome)))


def _disposition(outcome: ProgramOutcome) -> InvocationDisposition:
    return {
        ProgramStatus.COMPLETED: InvocationDisposition.COMPLETED,
        ProgramStatus.PROVIDER_FAILED: InvocationDisposition.PROVIDER_FAILED,
        ProgramStatus.MALFORMED_OUTPUT: InvocationDisposition.MALFORMED_OUTPUT,
        ProgramStatus.CANCELLED: InvocationDisposition.CANCELLED,
    }[outcome.status]


def _proposal_result(entry: JournalEntry) -> ProposalNodeResult:
    if entry.disposition is InvocationDisposition.COMPLETED:
        assert entry.output_digest is not None
        return ProposalNodeResult(ProposalDisposition.COMPLETED, entry.output_digest)
    assert entry.error_code is not None
    return ProposalNodeResult(
        {
            InvocationDisposition.PROVIDER_FAILED: ProposalDisposition.PROVIDER_FAILED,
            InvocationDisposition.MALFORMED_OUTPUT: ProposalDisposition.MALFORMED_OUTPUT,
            InvocationDisposition.CANCELLED: ProposalDisposition.CANCELLED,
            InvocationDisposition.BUDGET_EXHAUSTED: ProposalDisposition.BUDGET_EXHAUSTED,
            InvocationDisposition.INTERRUPTED: ProposalDisposition.PROVIDER_FAILED,
        }[entry.disposition],
        error_code=entry.error_code,
    )


def _critique_result(entry: JournalEntry) -> CritiqueNodeResult:
    if entry.disposition is InvocationDisposition.COMPLETED:
        assert entry.output_digest is not None
        return CritiqueNodeResult(CritiqueDisposition.COMPLETED, entry.output_digest)
    assert entry.error_code is not None
    return CritiqueNodeResult(
        {
            InvocationDisposition.PROVIDER_FAILED: CritiqueDisposition.PROVIDER_FAILED,
            InvocationDisposition.MALFORMED_OUTPUT: CritiqueDisposition.MALFORMED_OUTPUT,
            InvocationDisposition.CANCELLED: CritiqueDisposition.CANCELLED,
            InvocationDisposition.BUDGET_EXHAUSTED: CritiqueDisposition.BUDGET_EXHAUSTED,
            InvocationDisposition.INTERRUPTED: CritiqueDisposition.PROVIDER_FAILED,
        }[entry.disposition],
        error_code=entry.error_code,
    )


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


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise JournalError("journal contains a duplicate member")
        result[key] = value
    return result
