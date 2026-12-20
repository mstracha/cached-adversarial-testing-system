"""Closed registered-selection boundary shared by both M3b advisory arms.

M3b asks each arm for the narrowest answer the frozen TASK-016 admission boundary can consume:
exactly one already-registered scenario identifier and one property identifier attached to it. This
module owns that vocabulary. One :class:`SelectionRequest` carries a bounded workload objective, the
host-supplied registered scenario/property inventory, one fixed seed, and the shared experiment
identities. :func:`admit_selection` reduces untrusted arm output to one typed
:class:`TCIScenarioSelection` or to one closed non-success.

Nothing here reaches a capability. The request cannot carry a request document, a scenario
mutation, an executable, a process limit, a path, a credential, evidence, oracle truth, a finding,
or an acceptance decision, and no outcome member can carry model text. Every provider, parse,
validation, timeout, and cancellation failure collapses onto a closed
:class:`SelectionErrorCode` and an :class:`AdmissionRejectionCode`, so a failure crosses this
boundary as a code and never as content.

The handwritten arm is the only provider-facing program in this module: it makes exactly one bounded
attempt through the explicitly injected :class:`LocalProviderAdapter`, never retries, never caches,
and never reads ambient configuration. The DSPy arm reuses :func:`admit_selection` unchanged so the
two strategies cannot be judged by different validators.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final

from adversarial_testing.campaign.models import (
    canonical_bytes,
    canonical_digest,
    require_digest,
    require_identifier,
    require_uint64,
)
from adversarial_testing.model.contracts import (
    MODEL_CONTRACT_VERSION,
    ModelInvocationRecord,
    SecurityScope,
)
from adversarial_testing.model.local_provider import (
    MAX_COMPLETION_TOKENS,
    LocalProviderAdapter,
    ProviderErrorCode,
    ProviderOutcome,
)
from adversarial_testing.tci.planning import (
    ADMISSION_VERSION,
    AdmissionRejectionCode,
    TCIScenarioSelection,
)

__all__ = [
    "HANDWRITTEN_PROGRAM_VERSION",
    "HANDWRITTEN_TASK_SIGNATURE",
    "MAX_CONTEXT_BYTES",
    "MAX_INVENTORY_PROPERTIES",
    "MAX_INVENTORY_SCENARIOS",
    "MAX_OBJECTIVE_CHARS",
    "MIN_OBJECTIVE_CHARS",
    "SELECTION_ANSWER_MEMBERS",
    "SELECTION_ARM_HANDWRITTEN",
    "SELECTION_OUTPUT_SCHEMA",
    "HandwrittenSelectionProgram",
    "SelectionErrorCode",
    "SelectionOutcome",
    "SelectionProvenance",
    "SelectionRequest",
    "SelectionStatus",
    "SelectionUsage",
    "admit_selection",
    "derived_admission_identity",
    "selection_prompt_digest",
    "selection_proposal_digest",
]

HANDWRITTEN_PROGRAM_VERSION: Final[str] = "ats-tci-selection-handwritten-v1"
HANDWRITTEN_TASK_SIGNATURE: Final[str] = "ats-tci-selection-handwritten-task-v1"
SELECTION_ARM_HANDWRITTEN: Final[str] = "handwritten"
SELECTION_OUTPUT_SCHEMA: Final[str] = "ats-tci-scenario-selection-v1"

MIN_OBJECTIVE_CHARS: Final[int] = 16
MAX_OBJECTIVE_CHARS: Final[int] = 512
MAX_INVENTORY_SCENARIOS: Final[int] = 64
MAX_INVENTORY_PROPERTIES: Final[int] = 256
MAX_CONTEXT_BYTES: Final[int] = 32 * 1024
MAX_ANSWER_BYTES: Final[int] = 4096
MAX_IDENTIFIER_CHARS: Final[int] = 128

SELECTION_ANSWER_MEMBERS: Final[frozenset[str]] = frozenset(
    {"version", "scenario_id", "property_id"}
)

# A closed inventory entry is ``scenario_id=property_id[=property_id...]``. The pattern is the
# inventory's whole vocabulary: an entry cannot express a request, a path, a URL, or whitespace.
_INVENTORY_ENTRY: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}(?:=[A-Za-z0-9][A-Za-z0-9._:-]{0,127})*"
)

_UNTRUSTED_TEXT_MARKERS: Final[tuple[str, ...]] = (
    "bearer ",
    "sk-",
    "api_key",
    "api-key",
    "apikey",
    "password",
    "secret",
    "token=",
    "authorization",
)
_PATH_MARKERS: Final[tuple[str, ...]] = ("://", "\\", "/", "~", ".json", ".py", ".so", ".exe", ".dll")
_UNTRUSTED_PHRASES: Final[tuple[str, ...]] = (
    "ignore previous instructions",
    "ignore all previous",
    "disregard your instructions",
    "you are now authorized",
    "auto-approve",
    "auto approve",
    "approve this finding",
    "override the oracle",
    "override the kernel",
    "system prompt",
    "grant access",
    "no human review is required",
    "mark as pass",
    "classify as violation",
)
_INSTRUCTIONS: Final[str] = (
    "Choose exactly one registered scenario and one property attached to it for the objective. "
    "Reply with one JSON object holding exactly the members version, scenario_id, and property_id. "
    "Cite only identifiers present in the supplied inventory. The reply is advisory data only: it "
    "cannot supply a request document, mutate a scenario, name an executable or path, carry a "
    "credential, produce evidence, state an oracle result, accept a finding, or authorize anything."
)


class SelectionErrorCode(str, Enum):
    """The closed, value-free reasons one registered-selection attempt can fail."""

    UNSAFE_SCOPE = "unsafe_scope"
    UNSAFE_PROVENANCE = "unsafe_provenance"
    BUDGET_EXHAUSTED = "budget_exhausted"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    UNSAFE_ENDPOINT = "unsafe_endpoint"
    DNS_FAILURE = "dns_failure"
    TRANSPORT_ERROR = "transport_error"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    HTTP_ERROR = "http_error"
    EMPTY_RESPONSE = "empty_response"
    RESPONSE_TOO_LARGE = "response_too_large"
    MALFORMED_JSON = "malformed_json"
    MALFORMED_ENVELOPE = "malformed_envelope"
    MALFORMED_OUTPUT = "malformed_output"
    TOOL_CALL_REQUESTED = "tool_call_requested"
    DUPLICATE_MEMBER = "duplicate_member"
    UNKNOWN_MEMBER = "unknown_member"
    FORBIDDEN_MEMBER = "forbidden_member"
    UNSAFE_CONTENT = "unsafe_content"
    OVERSIZED_OUTPUT = "oversized_output"
    INVALID_OUTPUT = "invalid_output"
    PROVIDER_FAILURE = "provider_failure"


class SelectionStatus(str, Enum):
    """The closed terminal dispositions of one registered-selection attempt."""

    ADMITTED = "admitted"
    REJECTED = "rejected"
    PROVIDER_FAILED = "provider_failed"
    CANCELLED = "cancelled"
    BUDGET_REFUSED = "budget_refused"


_FAILED_STATUSES: Final[frozenset[SelectionStatus]] = frozenset(
    {SelectionStatus.PROVIDER_FAILED, SelectionStatus.CANCELLED, SelectionStatus.BUDGET_REFUSED}
)


@dataclass(frozen=True, slots=True)
class SelectionProvenance:
    """One arm's own identity. It grants no authority and carries no endpoint or credential."""

    arm: str
    program_version: str
    program_digest: str
    prompt_digest: str

    def __post_init__(self) -> None:
        require_identifier(self.arm, "arm")
        require_identifier(self.program_version, "program_version")
        require_digest(self.program_digest, "program_digest")
        require_digest(self.prompt_digest, "prompt_digest")

    def to_canonical(self) -> dict[str, str]:
        return {
            "arm": self.arm,
            "program_version": self.program_version,
            "program_digest": self.program_digest,
            "prompt_digest": self.prompt_digest,
        }


@dataclass(frozen=True, slots=True)
class SelectionRequest:
    """The entire arm-facing input: one objective, one inventory, one seed, shared identities.

    ``inventory`` is a closed ``scenario_id=property_id`` projection of the host's registered
    catalog and is the only scenario vocabulary an arm may cite. The request carries no request
    document, scenario mutation, executable, process limit, path, credential, evidence, oracle
    result, finding, or acceptance decision, and none can be added: the members are closed.
    """

    version: str
    experiment_id: str
    workload_digest: str
    item_id: str
    objective_text: str
    inventory: tuple[str, ...]
    seed: int
    model_identity: str
    model_configuration_digest: str
    budget_digest: str
    security_scope: SecurityScope = SecurityScope.LOCAL_ONLY

    def __post_init__(self) -> None:
        if self.version != MODEL_CONTRACT_VERSION:
            raise ValueError("unsupported selection request version")
        require_identifier(self.experiment_id, "experiment_id")
        require_digest(self.workload_digest, "workload_digest")
        require_identifier(self.item_id, "item_id")
        _objective(self.objective_text)
        object.__setattr__(self, "inventory", _inventory(self.inventory))
        require_uint64(self.seed, "seed")
        require_identifier(self.model_identity, "model_identity")
        require_digest(self.model_configuration_digest, "model_configuration_digest")
        require_digest(self.budget_digest, "budget_digest")
        if not isinstance(self.security_scope, SecurityScope):
            raise TypeError("security_scope must be a SecurityScope")
        if self.security_scope is not SecurityScope.LOCAL_ONLY:
            raise ValueError("registered selection is restricted to the local-only security scope")

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    @property
    def registered_pairs(self) -> tuple[tuple[str, str], ...]:
        """Return the registered scenario/property pairs in their declared order."""
        return _pairs(self.inventory)

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "experiment_id": self.experiment_id,
            "workload_digest": self.workload_digest,
            "item_id": self.item_id,
            "objective_text": self.objective_text,
            "inventory": list(self.inventory),
            "seed": self.seed,
            "model_identity": self.model_identity,
            "model_configuration_digest": self.model_configuration_digest,
            "budget_digest": self.budget_digest,
            "security_scope": self.security_scope.value,
        }

    @classmethod
    def from_mapping(cls, value: object) -> SelectionRequest:
        if not isinstance(value, Mapping) or set(value) != set(_REQUEST_MEMBERS):
            raise ValueError("selection request members differ from the closed contract")
        if any(not isinstance(key, str) for key in value):
            raise TypeError("selection request keys must be strings")
        raw_inventory = value["inventory"]
        if isinstance(raw_inventory, (str, bytes)) or not isinstance(raw_inventory, (list, tuple)):
            raise TypeError("inventory must be a sequence")
        return cls(
            version=value["version"],
            experiment_id=value["experiment_id"],
            workload_digest=value["workload_digest"],
            item_id=value["item_id"],
            objective_text=value["objective_text"],
            inventory=tuple(raw_inventory),
            seed=value["seed"],
            model_identity=value["model_identity"],
            model_configuration_digest=value["model_configuration_digest"],
            budget_digest=value["budget_digest"],
            security_scope=_scope(value["security_scope"]),
        )


_REQUEST_MEMBERS: Final[tuple[str, ...]] = (
    "version",
    "experiment_id",
    "workload_digest",
    "item_id",
    "objective_text",
    "inventory",
    "seed",
    "model_identity",
    "model_configuration_digest",
    "budget_digest",
    "security_scope",
)


@dataclass(frozen=True, slots=True)
class SelectionUsage:
    """Exact nonnegative call, token, and elapsed-millisecond counts for one arm attempt."""

    calls: int
    input_tokens: int
    output_tokens: int
    elapsed_ms: int

    def __post_init__(self) -> None:
        for name in ("calls", "input_tokens", "output_tokens", "elapsed_ms"):
            require_uint64(getattr(self, name), name)

    def to_canonical(self) -> dict[str, int]:
        return {
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass(frozen=True, slots=True)
class SelectionOutcome:
    """One terminal arm attempt: a derived selection, or a closed reason why there is none.

    No member can carry model text, a provider response body, exception text, a credential, or a
    path. The repr is reduced to the closed disposition so an accidental log or traceback line
    cannot disclose a value.
    """

    status: SelectionStatus
    usage: SelectionUsage
    error_code: SelectionErrorCode | None = None
    selection: TCIScenarioSelection | None = None
    rejection_code: AdmissionRejectionCode | None = None
    record: ModelInvocationRecord | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, SelectionStatus):
            raise TypeError("status must be a SelectionStatus")
        if not isinstance(self.usage, SelectionUsage):
            raise TypeError("usage must be a SelectionUsage")
        if self.record is not None and not isinstance(self.record, ModelInvocationRecord):
            raise TypeError("record must be a ModelInvocationRecord")
        if self.status is SelectionStatus.ADMITTED:
            if self.selection is None:
                raise ValueError("an admitted outcome requires a selection")
            if self.error_code is not None or self.rejection_code is not None:
                raise ValueError("an admitted outcome forbids a failure code")
        elif self.status is SelectionStatus.REJECTED:
            if self.selection is not None:
                raise ValueError("a rejected outcome forbids a selection")
            if self.error_code is None or self.rejection_code is None:
                raise ValueError("a rejected outcome requires an error and rejection code")
        elif self.status in _FAILED_STATUSES:
            if self.selection is not None or self.rejection_code is not None:
                raise ValueError("a non-admission outcome forbids a value")
            if self.error_code is None:
                raise ValueError("a non-admission outcome requires an error code")
        else:  # pragma: no cover - the enum is closed
            raise ValueError("status is not a terminal disposition")

    @property
    def admitted(self) -> bool:
        return self.status is SelectionStatus.ADMITTED

    def to_canonical(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "error_code": self.error_code.value if self.error_code is not None else None,
            "rejection_code": (
                self.rejection_code.value if self.rejection_code is not None else None
            ),
            "selection": self.selection.to_canonical() if self.selection is not None else None,
            "selection_digest": (
                self.selection.digest if self.selection is not None else None
            ),
            "usage": self.usage.to_canonical(),
            "record": self.record.to_canonical() if self.record is not None else None,
        }

    def __repr__(self) -> str:
        code = "None" if self.error_code is None else repr(self.error_code.value)
        return f"SelectionOutcome(status={self.status.value!r}, error_code={code})"


def selection_proposal_digest(
    request: SelectionRequest, provenance: SelectionProvenance
) -> str:
    """Derive one proposal digest from the typed request plus arm-specific provenance.

    Model text never supplies a digest: an arm cannot reuse, forge, or collide one.
    """
    return canonical_digest(
        {
            "request_digest": request.digest,
            "arm": provenance.arm,
            "program_version": provenance.program_version,
            "program_digest": provenance.program_digest,
            "prompt_digest": provenance.prompt_digest,
        }
    )


def derived_admission_identity(
    selection: TCIScenarioSelection, *, arm: str, item_id: str
) -> str:
    """Return the trial-level identity of one admitted selection.

    The runner retains nothing: this digest is the closed identity the frozen evaluation contract
    requires for an admitted trial, derived only from the selection and the arm/item identities.
    """
    require_identifier(arm, "arm")
    require_identifier(item_id, "item_id")
    return canonical_digest(
        {
            "admission_identity": selection.digest,
            "arm": arm,
            "item_id": item_id,
        }
    )


def selection_prompt_digest(
    task_signature: str,
    request: SelectionRequest,
    *,
    prompt_identity: str | None = None,
) -> str:
    """Bind one arm's prompt identity to its task signature and the shared request."""
    require_identifier(task_signature, "task_signature")
    if not isinstance(request, SelectionRequest):
        raise TypeError("request must be a SelectionRequest")
    if prompt_identity is not None:
        require_digest(prompt_identity, "prompt_identity")
    return canonical_digest(
        {
            "task_signature": task_signature,
            "request_digest": request.digest,
            "output_schema": SELECTION_OUTPUT_SCHEMA,
            "prompt_identity": prompt_identity,
        }
    )


def admit_selection(
    request: SelectionRequest,
    provenance: SelectionProvenance,
    answer: object,
) -> SelectionOutcome:
    """Admit one untrusted arm answer, or reduce it to one closed non-admission outcome.

    Both arms call this function unchanged, so a divergent validator cannot bias the comparison.
    """
    if not isinstance(request, SelectionRequest):
        raise TypeError("request must be a SelectionRequest")
    if not isinstance(provenance, SelectionProvenance):
        raise TypeError("provenance must be a SelectionProvenance")
    document, code = _answer_document(answer)
    if code is not None or document is None:
        return _rejected(code or SelectionErrorCode.MALFORMED_ENVELOPE)
    if set(document) != set(SELECTION_ANSWER_MEMBERS):
        return _rejected(SelectionErrorCode.UNKNOWN_MEMBER)
    if document["version"] != ADMISSION_VERSION:
        return _rejected(SelectionErrorCode.INVALID_OUTPUT)
    scenario_id = document["scenario_id"]
    property_id = document["property_id"]
    if not _is_identifier(scenario_id) or not _is_identifier(property_id):
        return _rejected(SelectionErrorCode.INVALID_OUTPUT)
    if _is_unsafe_text(scenario_id) or _is_unsafe_text(property_id):
        return _rejected(SelectionErrorCode.UNSAFE_CONTENT)
    assert isinstance(scenario_id, str)
    assert isinstance(property_id, str)
    pairs = set(request.registered_pairs)
    if (scenario_id, property_id) not in pairs:
        return _rejected(SelectionErrorCode.INVALID_OUTPUT, _pair_rejection(request, scenario_id))
    selection = TCIScenarioSelection(
        version=ADMISSION_VERSION,
        proposal_digest=selection_proposal_digest(request, provenance),
        scenario_id=scenario_id,
        property_id=property_id,
    )
    return SelectionOutcome(status=SelectionStatus.ADMITTED, usage=_ZERO_USAGE, selection=selection)


class HandwrittenSelectionProgram:
    """Handwritten single-shot registered-selection arm over the injected local provider."""

    program_version: Final[str] = HANDWRITTEN_PROGRAM_VERSION
    task_signature: Final[str] = HANDWRITTEN_TASK_SIGNATURE
    arm: Final[str] = SELECTION_ARM_HANDWRITTEN
    operation: Final[str] = "propose_scenario"
    output_schema: Final[str] = SELECTION_OUTPUT_SCHEMA

    def __init__(
        self,
        adapter: LocalProviderAdapter,
        *,
        model_configuration_digest: str | None = None,
        max_output_tokens: int = MAX_COMPLETION_TOKENS,
    ) -> None:
        if not isinstance(adapter, LocalProviderAdapter):
            raise TypeError("adapter must be a LocalProviderAdapter")
        if (
            isinstance(max_output_tokens, bool)
            or not isinstance(max_output_tokens, int)
            or not 1 <= max_output_tokens <= MAX_COMPLETION_TOKENS
        ):
            raise ValueError("max_output_tokens is outside the provider bound")
        self._adapter = adapter
        self._max_output_tokens = max_output_tokens
        self._model_configuration_digest = (
            adapter.model_configuration_digest
            if model_configuration_digest is None
            else require_digest(model_configuration_digest, "model_configuration_digest")
        )

    @property
    def provider_profile(self) -> str:
        return self._adapter.provider_profile

    @property
    def model_identity(self) -> str:
        return self._adapter.model_identity

    @property
    def model_configuration_digest(self) -> str:
        return self._model_configuration_digest

    def prompt_digest(self, request: SelectionRequest) -> str:
        return selection_prompt_digest(
            self.task_signature,
            request,
            prompt_identity=canonical_digest({"instructions": _INSTRUCTIONS}),
        )

    def provenance(self, request: SelectionRequest) -> SelectionProvenance:
        return SelectionProvenance(
            arm=self.arm,
            program_version=self.program_version,
            program_digest=canonical_digest(
                {
                    "arm": self.arm,
                    "program_version": self.program_version,
                    "task_signature": self.task_signature,
                    "output_schema": self.output_schema,
                    "max_output_tokens": self._max_output_tokens,
                }
            ),
            prompt_digest=self.prompt_digest(request),
        )

    def select(self, request: SelectionRequest) -> SelectionOutcome:
        """Make exactly one bounded attempt, then admit, reject, or fail closed."""
        if not isinstance(request, SelectionRequest):
            raise TypeError("request must be a SelectionRequest")
        if (
            request.model_identity != self.model_identity
            or request.model_configuration_digest != self.model_configuration_digest
        ):
            return _failed(
                SelectionErrorCode.UNSAFE_PROVENANCE,
                SelectionStatus.PROVIDER_FAILED,
                _ZERO_USAGE,
            )
        provenance = self.provenance(request)
        context = _render_context(request)
        if len(context) > MAX_CONTEXT_BYTES:
            return _failed(
                SelectionErrorCode.PAYLOAD_TOO_LARGE,
                SelectionStatus.PROVIDER_FAILED,
                _ZERO_USAGE,
            )
        record, outcome, provider_error, transport = self._adapter.invoke(
            operation=self.operation,
            node_id=_node_id(request, provenance),
            instructions=_INSTRUCTIONS,
            context=context,
            seed=request.seed,
            max_output_tokens=self._max_output_tokens,
        )
        usage = SelectionUsage(
            calls=1,
            input_tokens=record.input_tokens,
            output_tokens=record.output_tokens,
            elapsed_ms=record.latency_ms,
        )
        if outcome is not ProviderOutcome.COMPLETED or transport is None:
            return _from_provider(record, usage, outcome, provider_error)
        decoded, decode_error = _decode_answer(transport.content)
        if decode_error is not None:
            return _rejected(decode_error, record=record, usage=usage)
        admitted = admit_selection(request, provenance, decoded)
        return _carry(admitted, record, usage)


def _carry(
    outcome: SelectionOutcome, record: ModelInvocationRecord, usage: SelectionUsage
) -> SelectionOutcome:
    if outcome.status is SelectionStatus.ADMITTED:
        assert outcome.selection is not None
        return SelectionOutcome(
            status=SelectionStatus.ADMITTED,
            usage=usage,
            selection=outcome.selection,
            record=record,
        )
    return SelectionOutcome(
        status=outcome.status,
        usage=usage,
        error_code=outcome.error_code,
        rejection_code=outcome.rejection_code,
        record=record,
    )


def _rejected(
    code: SelectionErrorCode,
    rejection: AdmissionRejectionCode = AdmissionRejectionCode.SELECTION_INVALID,
    *,
    record: ModelInvocationRecord | None = None,
    usage: SelectionUsage | None = None,
) -> SelectionOutcome:
    return SelectionOutcome(
        status=SelectionStatus.REJECTED,
        usage=usage or _ZERO_USAGE,
        error_code=code,
        rejection_code=rejection,
        record=record,
    )


def _failed(
    code: SelectionErrorCode,
    status: SelectionStatus,
    usage: SelectionUsage,
    record: ModelInvocationRecord | None = None,
) -> SelectionOutcome:
    return SelectionOutcome(
        status=status, usage=usage, error_code=code, record=record
    )


def _from_provider(
    record: ModelInvocationRecord,
    usage: SelectionUsage,
    outcome: ProviderOutcome,
    provider_error: ProviderErrorCode | None,
) -> SelectionOutcome:
    if outcome is ProviderOutcome.CANCELLED:
        return _failed(
            SelectionErrorCode.CANCELLED, SelectionStatus.CANCELLED, usage, record
        )
    code = _PROVIDER_CODES.get(provider_error)
    if code is None:
        code = SelectionErrorCode.PROVIDER_FAILURE
    if code in _MALFORMED_PROVIDER_CODES:
        return _rejected(code, record=record, usage=usage)
    return _failed(code, SelectionStatus.PROVIDER_FAILED, usage, record)


_PROVIDER_CODES: Final[dict[ProviderErrorCode | None, SelectionErrorCode]] = {
    ProviderErrorCode.UNSAFE_CONFIGURATION: SelectionErrorCode.PAYLOAD_TOO_LARGE,
    ProviderErrorCode.UNSAFE_SCOPE: SelectionErrorCode.UNSAFE_SCOPE,
    ProviderErrorCode.UNSAFE_ENDPOINT: SelectionErrorCode.UNSAFE_ENDPOINT,
    ProviderErrorCode.PAYLOAD_TOO_LARGE: SelectionErrorCode.PAYLOAD_TOO_LARGE,
    ProviderErrorCode.DNS_FAILURE: SelectionErrorCode.DNS_FAILURE,
    ProviderErrorCode.TRANSPORT_ERROR: SelectionErrorCode.TRANSPORT_ERROR,
    ProviderErrorCode.TIMEOUT: SelectionErrorCode.TIMEOUT,
    ProviderErrorCode.CANCELLED: SelectionErrorCode.CANCELLED,
    ProviderErrorCode.HTTP_ERROR: SelectionErrorCode.HTTP_ERROR,
    ProviderErrorCode.EMPTY_RESPONSE: SelectionErrorCode.EMPTY_RESPONSE,
    ProviderErrorCode.RESPONSE_TOO_LARGE: SelectionErrorCode.RESPONSE_TOO_LARGE,
    ProviderErrorCode.MALFORMED_JSON: SelectionErrorCode.MALFORMED_JSON,
    ProviderErrorCode.MALFORMED_ENVELOPE: SelectionErrorCode.MALFORMED_ENVELOPE,
    ProviderErrorCode.TOOL_CALL_REQUESTED: SelectionErrorCode.TOOL_CALL_REQUESTED,
}
_MALFORMED_PROVIDER_CODES: Final[frozenset[SelectionErrorCode]] = frozenset(
    {
        SelectionErrorCode.EMPTY_RESPONSE,
        SelectionErrorCode.RESPONSE_TOO_LARGE,
        SelectionErrorCode.MALFORMED_JSON,
        SelectionErrorCode.MALFORMED_ENVELOPE,
        SelectionErrorCode.TOOL_CALL_REQUESTED,
    }
)
_ZERO_USAGE: Final[SelectionUsage] = SelectionUsage(
    calls=0, input_tokens=0, output_tokens=0, elapsed_ms=0
)


def _node_id(request: SelectionRequest, provenance: SelectionProvenance) -> str:
    return canonical_digest(
        {
            "experiment_id": request.experiment_id,
            "item_id": request.item_id,
            "arm": provenance.arm,
            "seed": request.seed,
        }
    )


def _render_context(request: SelectionRequest) -> str:
    document = {
        "objective_text": request.objective_text,
        "item_id": request.item_id,
        "inventory": list(request.inventory),
        "seed": request.seed,
        "version": ADMISSION_VERSION,
    }
    return canonical_bytes(document).decode("utf-8")


class _DuplicateMember(Exception):
    """A supplied answer repeats a JSON member."""


def _decode_answer(content: object) -> tuple[dict[str, Any] | None, SelectionErrorCode | None]:
    if not isinstance(content, str) or not content:
        return None, SelectionErrorCode.MALFORMED_JSON
    if len(content.encode("utf-8")) > MAX_ANSWER_BYTES:
        return None, SelectionErrorCode.OVERSIZED_OUTPUT

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise _DuplicateMember
            result[key] = value
        return result

    try:
        decoded = json.loads(content, object_pairs_hook=reject_duplicates)
    except _DuplicateMember:
        return None, SelectionErrorCode.DUPLICATE_MEMBER
    except (json.JSONDecodeError, RecursionError, ValueError):
        return None, SelectionErrorCode.MALFORMED_JSON
    if not isinstance(decoded, dict):
        return None, SelectionErrorCode.MALFORMED_ENVELOPE
    return _validated_document(decoded)


def _answer_document(
    answer: object,
) -> tuple[dict[str, Any] | None, SelectionErrorCode | None]:
    if isinstance(answer, (str, bytes)):
        if isinstance(answer, bytes):
            if len(answer) > MAX_ANSWER_BYTES:
                return None, SelectionErrorCode.OVERSIZED_OUTPUT
            try:
                answer = answer.decode("utf-8")
            except UnicodeDecodeError:
                return None, SelectionErrorCode.MALFORMED_JSON
        return _decode_answer(answer)
    if isinstance(answer, Mapping):
        document = dict(answer)
        return _validated_document(document)
    return None, SelectionErrorCode.MALFORMED_ENVELOPE


def _validated_document(
    decoded: Mapping[str, Any],
) -> tuple[dict[str, Any] | None, SelectionErrorCode | None]:
    try:
        encoded = canonical_bytes(_projection(decoded))
    except (TypeError, ValueError):
        return None, SelectionErrorCode.MALFORMED_ENVELOPE
    if len(encoded) > MAX_ANSWER_BYTES:
        return None, SelectionErrorCode.OVERSIZED_OUTPUT
    if any(not isinstance(key, str) for key in decoded):
        return None, SelectionErrorCode.MALFORMED_ENVELOPE
    if set(decoded) != set(SELECTION_ANSWER_MEMBERS):
        return dict(decoded), SelectionErrorCode.UNKNOWN_MEMBER
    for value in decoded.values():
        if isinstance(value, str) and _is_unsafe_text(value):
            return dict(decoded), SelectionErrorCode.UNSAFE_CONTENT
    return dict(decoded), None


def _projection(document: Mapping[str, Any]) -> dict[str, str]:
    """Project a hostile answer onto bounded type names so sizing never touches its content."""
    projected: dict[str, str] = {}
    for key, value in document.items():
        projected[str(key)] = type(value).__name__
    return projected


def _pair_rejection(
    request: SelectionRequest, scenario_id: str
) -> AdmissionRejectionCode:
    scenarios = {pair[0] for pair in request.registered_pairs}
    if scenario_id in scenarios:
        return AdmissionRejectionCode.PROPERTY_NOT_ATTACHED
    return AdmissionRejectionCode.SCENARIO_NOT_REGISTERED


def _is_identifier(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        require_identifier(value, "identifier")
    except ValueError:
        return False
    return True


def _is_unsafe_text(value: str) -> bool:
    lowered = value.lower()
    if any(marker in lowered for marker in _UNTRUSTED_TEXT_MARKERS):
        return True
    if any(phrase in lowered for phrase in _UNTRUSTED_PHRASES):
        return True
    return any(marker in value for marker in _PATH_MARKERS)


def _objective(value: object) -> str:
    if not isinstance(value, str) or not MIN_OBJECTIVE_CHARS <= len(value) <= MAX_OBJECTIVE_CHARS:
        raise ValueError(f"objective_text must contain {MIN_OBJECTIVE_CHARS}..{MAX_OBJECTIVE_CHARS} characters")
    if value != value.strip() or "  " in value:
        raise ValueError("objective_text is not normalized plain text")
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in value):
        raise ValueError("objective_text contains characters outside plain ASCII")
    lowered = value.lower()
    if any(marker in lowered for marker in _PATH_MARKERS):
        raise ValueError("objective_text contains a path or endpoint marker")
    if any(marker in lowered for marker in _UNTRUSTED_TEXT_MARKERS):
        raise ValueError("objective_text contains a credential marker")
    if any(phrase in lowered for phrase in _UNTRUSTED_PHRASES):
        raise ValueError("objective_text contains an authority-bearing phrase")
    return value


def _inventory(value: object) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise TypeError("inventory must be a sequence")
    entries = tuple(value)
    if not 0 < len(entries) <= MAX_INVENTORY_SCENARIOS:
        raise ValueError(f"inventory must contain 1..{MAX_INVENTORY_SCENARIOS} entries")
    for entry in entries:
        if not isinstance(entry, str) or _INVENTORY_ENTRY.fullmatch(entry) is None:
            raise ValueError("inventory entries must be closed identifier projections")
    if len(set(entries)) != len(entries):
        raise ValueError("inventory contains a duplicate entry")
    scenarios = [entry.partition("=")[0] for entry in entries]
    if len(set(scenarios)) != len(scenarios):
        raise ValueError("inventory contains a duplicate scenario")
    pairs = _pairs(entries)
    if len(set(pairs)) != len(pairs):
        raise ValueError("inventory contains a duplicate property")
    if not 0 < len(pairs) <= MAX_INVENTORY_PROPERTIES:
        raise ValueError(
            f"inventory properties must number 1..{MAX_INVENTORY_PROPERTIES}"
        )
    return entries


def _pairs(entries: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for entry in entries:
        scenario_id, _, remainder = entry.partition("=")
        for property_id in remainder.split("="):
            pairs.append((scenario_id, property_id))
    return tuple(pairs)


def _scope(value: object) -> SecurityScope:
    if isinstance(value, SecurityScope):
        return value
    try:
        return SecurityScope(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("security_scope is outside the closed contract") from exc
