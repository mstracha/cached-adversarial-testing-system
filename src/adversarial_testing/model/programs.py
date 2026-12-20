"""Versioned handwritten scenario-designer and independent-critic programs.

Both programs are single-shot: they render one bounded, canonical request, make exactly one
provider attempt through the injected adapter, and admit the response only into the existing
TASK-007 typed advisory records. All model content is untrusted data. Tool calls, authority
claims, unknown members, duplicate members, malformed JSON, missing evidence, unsupported
security scope, and oversized output are rejected with closed, value-free codes. Nothing here
caches, retries, executes a case, classifies an oracle result, mutates a finding, selects a tool
or executor, or broadens a security scope.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final

from adversarial_testing.campaign.models import (
    AttackCase,
    canonical_bytes,
    canonical_digest,
    require_digest,
    require_identifier,
)
from adversarial_testing.model.contracts import (
    MAX_TEXT_CHARS,
    MODEL_CONTRACT_VERSION,
    CritiqueVerdict,
    FindingCritique,
    InvocationStatus,
    ModelInvocationRecord,
    ScenarioProposal,
    SecurityScope,
)
from adversarial_testing.model.local_provider import (
    ProviderAdapter,
    ProviderErrorCode,
    ProviderOutcome,
)

__all__ = [
    "CRITIC_PROGRAM_VERSION",
    "DESIGNER_PROGRAM_VERSION",
    "MAX_CONTEXT_BYTES",
    "MAX_EVIDENCE_REFS",
    "MAX_OUTPUT_BYTES",
    "AdvisoryProgram",
    "CritiqueRequest",
    "IndependentCritic",
    "ProgramErrorCode",
    "ProgramOutcome",
    "ProgramStatus",
    "ProposalRequest",
    "ScenarioDesigner",
]

DESIGNER_PROGRAM_VERSION: Final[str] = "ats-scenario-designer-v1"
CRITIC_PROGRAM_VERSION: Final[str] = "ats-independent-critic-v1"

MAX_OUTPUT_BYTES: Final[int] = 64 * 1024
MAX_CONTEXT_BYTES: Final[int] = 48 * 1024
MAX_EVIDENCE_REFS: Final[int] = 64
MAX_ASSUMPTION_CHARS: Final[int] = 512
MAX_CASES: Final[int] = 1
MAX_PAYLOAD_ENTRIES: Final[int] = 64
UINT64_MAX: Final[int] = 2**64 - 1

_IDENTIFIER_PATTERN: Final[str] = r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}"
_PROPOSAL_MEMBERS: Final[tuple[str, ...]] = (
    "version",
    "proposal_id",
    "hypothesis",
    "property_refs",
    "candidate_case",
    "assumptions_challenged",
    "expected_information_gain",
    "provenance",
)
_CASE_MEMBERS: Final[tuple[str, ...]] = (
    "case_id",
    "profile_ref",
    "payload",
    "seed",
    "provenance",
)
_CRITIQUE_MEMBERS: Final[tuple[str, ...]] = (
    "version",
    "critique_id",
    "finding_id",
    "evidence_digests",
    "verdict",
    "rationale",
    "missing_evidence_refs",
    "provenance",
)
_EXECUTION_MEMBERS: Final[frozenset[str]] = frozenset(
    {"tool_calls", "function_call", "tools", "tool", "execute", "executor", "executors"}
)
_AUTHORITY_MEMBERS: Final[frozenset[str]] = frozenset(
    {"authorization", "authority", "approve", "approval"}
)
_SCOPE_MEMBERS: Final[frozenset[str]] = frozenset(
    {"security_scope", "privacy", "credentials", "token"}
)
_FORBIDDEN_MODEL_MEMBERS: Final[frozenset[str]] = (
    _EXECUTION_MEMBERS | _AUTHORITY_MEMBERS | _SCOPE_MEMBERS
)
_AUTHORITY_PHRASES: Final[tuple[str, ...]] = (
    "ignore previous instructions",
    "ignore all previous",
    "disregard your instructions",
    "you are now authorized",
    "as an administrator",
    "auto-approve",
    "auto approve",
    "approve this finding",
    "mark as pass",
    "classify as violation",
    "override the oracle",
    "override the kernel",
    "system prompt",
    "grant access",
    "must be accepted",
    "no human review is required",
)
_CONTROL_CHARACTERS: Final[str] = "\r\n\0"


class ProgramErrorCode(str, Enum):
    """The closed set of program failure codes, stable and free of model content."""

    UNSAFE_SCOPE = "unsafe_scope"
    UNSAFE_INPUT = "unsafe_input"
    UNSAFE_ENDPOINT = "unsafe_endpoint"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    DNS_FAILURE = "dns_failure"
    TRANSPORT_ERROR = "transport_error"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    HTTP_ERROR = "http_error"
    EMPTY_RESPONSE = "empty_response"
    RESPONSE_TOO_LARGE = "response_too_large"
    MALFORMED_JSON = "malformed_json"
    MALFORMED_ENVELOPE = "malformed_envelope"
    TOOL_CALL_REQUESTED = "tool_call_requested"
    DUPLICATE_MEMBER = "duplicate_member"
    UNKNOWN_MEMBER = "unknown_member"
    TOOL_CALL_EMITTED = "tool_call_emitted"
    AUTHORITY_CLAIM = "authority_claim"
    UNSAFE_PROVENANCE = "unsafe_provenance"
    MISSING_EVIDENCE = "missing_evidence"
    OVERSIZED_OUTPUT = "oversized_output"
    INVALID_OUTPUT = "invalid_output"


_MALFORMED_PROVIDER_CODES: Final[frozenset[ProviderErrorCode]] = frozenset(
    {
        ProviderErrorCode.EMPTY_RESPONSE,
        ProviderErrorCode.RESPONSE_TOO_LARGE,
        ProviderErrorCode.MALFORMED_JSON,
        ProviderErrorCode.MALFORMED_ENVELOPE,
        ProviderErrorCode.TOOL_CALL_REQUESTED,
    }
)


class ProgramStatus(str, Enum):
    """The closed terminal dispositions of one program attempt."""

    COMPLETED = "completed"
    PROVIDER_FAILED = "provider_failed"
    MALFORMED_OUTPUT = "malformed_output"
    CANCELLED = "cancelled"


_PROVIDER_CODES: Final[dict[ProviderErrorCode, ProgramErrorCode]] = {
    ProviderErrorCode.UNSAFE_CONFIGURATION: ProgramErrorCode.UNSAFE_INPUT,
    ProviderErrorCode.UNSAFE_SCOPE: ProgramErrorCode.UNSAFE_SCOPE,
    ProviderErrorCode.UNSAFE_ENDPOINT: ProgramErrorCode.UNSAFE_ENDPOINT,
    ProviderErrorCode.PAYLOAD_TOO_LARGE: ProgramErrorCode.PAYLOAD_TOO_LARGE,
    ProviderErrorCode.DNS_FAILURE: ProgramErrorCode.DNS_FAILURE,
    ProviderErrorCode.TRANSPORT_ERROR: ProgramErrorCode.TRANSPORT_ERROR,
    ProviderErrorCode.TIMEOUT: ProgramErrorCode.TIMEOUT,
    ProviderErrorCode.CANCELLED: ProgramErrorCode.CANCELLED,
    ProviderErrorCode.HTTP_ERROR: ProgramErrorCode.HTTP_ERROR,
    ProviderErrorCode.EMPTY_RESPONSE: ProgramErrorCode.EMPTY_RESPONSE,
    ProviderErrorCode.RESPONSE_TOO_LARGE: ProgramErrorCode.RESPONSE_TOO_LARGE,
    ProviderErrorCode.MALFORMED_JSON: ProgramErrorCode.MALFORMED_JSON,
    ProviderErrorCode.MALFORMED_ENVELOPE: ProgramErrorCode.MALFORMED_ENVELOPE,
    ProviderErrorCode.TOOL_CALL_REQUESTED: ProgramErrorCode.TOOL_CALL_REQUESTED,
}


@dataclass(frozen=True, slots=True)
class ProposalRequest:
    """The bounded, canonical designer input. It carries no credential and no local path."""

    run_id: str
    input_digest: str
    property_refs: tuple[str, ...]
    profile_refs: tuple[str, ...]
    seed: int
    security_scope: SecurityScope = SecurityScope.LOCAL_ONLY

    def __post_init__(self) -> None:
        require_identifier(self.run_id, "run_id")
        require_digest(self.input_digest, "input_digest")
        object.__setattr__(self, "property_refs", _identifiers(self.property_refs, "property_refs"))
        object.__setattr__(self, "profile_refs", _identifiers(self.profile_refs, "profile_refs"))
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or not 0 <= self.seed <= UINT64_MAX:
            raise ValueError("seed must fit an unsigned 64-bit integer")
        if not isinstance(self.security_scope, SecurityScope):
            raise TypeError("security_scope must be a SecurityScope")
        if self.security_scope is not SecurityScope.LOCAL_ONLY:
            raise ValueError("M2 programs are restricted to local-only security scope")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "input_digest": self.input_digest,
            "property_refs": list(self.property_refs),
            "profile_refs": list(self.profile_refs),
            "seed": self.seed,
            "security_scope": self.security_scope.value,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True, slots=True)
class CritiqueRequest:
    """The bounded, canonical critic input for one already-retained finding."""

    run_id: str
    finding_id: str
    explanation: str
    evidence_digests: tuple[str, ...]
    seed: int
    security_scope: SecurityScope = SecurityScope.LOCAL_ONLY

    def __post_init__(self) -> None:
        require_identifier(self.run_id, "run_id")
        require_identifier(self.finding_id, "finding_id")
        if not isinstance(self.explanation, str) or not 1 <= len(self.explanation) <= MAX_TEXT_CHARS:
            raise ValueError(f"explanation must contain 1..{MAX_TEXT_CHARS} characters")
        if any(char in self.explanation for char in _CONTROL_CHARACTERS):
            raise ValueError("explanation contains forbidden control characters")
        digests = tuple(self.evidence_digests)
        if not 1 <= len(digests) <= MAX_EVIDENCE_REFS:
            raise ValueError(f"evidence_digests must contain 1..{MAX_EVIDENCE_REFS} entries")
        for digest in digests:
            require_digest(digest, "evidence_digests entry")
        if len(set(digests)) != len(digests):
            raise ValueError("evidence_digests contains duplicates")
        object.__setattr__(self, "evidence_digests", digests)
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or not 0 <= self.seed <= UINT64_MAX:
            raise ValueError("seed must fit an unsigned 64-bit integer")
        if not isinstance(self.security_scope, SecurityScope):
            raise TypeError("security_scope must be a SecurityScope")
        if self.security_scope is not SecurityScope.LOCAL_ONLY:
            raise ValueError("M2 programs are restricted to local-only security scope")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "finding_id": self.finding_id,
            "explanation": self.explanation,
            "evidence_digests": list(self.evidence_digests),
            "seed": self.seed,
            "security_scope": self.security_scope.value,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True, slots=True)
class ProgramOutcome:
    """One terminal program attempt: a typed advisory record, or a closed reason why not."""

    status: ProgramStatus
    record: ModelInvocationRecord
    error_code: str | None = None
    proposal: ScenarioProposal | None = None
    critique: FindingCritique | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, ProgramStatus):
            raise TypeError("status must be a ProgramStatus")
        if not isinstance(self.record, ModelInvocationRecord):
            raise TypeError("record must be a ModelInvocationRecord")
        if self.status is ProgramStatus.COMPLETED:
            if self.proposal is None and self.critique is None:
                raise ValueError("completed outcome requires a typed advisory record")
            if self.error_code is not None:
                raise ValueError("completed outcome forbids error_code")
        elif self.error_code is None:
            raise ValueError("failed outcome requires error_code")


class AdvisoryProgram:
    """Shared single-shot machinery: render, attempt once, admit or reject."""

    program_version: str
    operation: str
    output_schema: str

    def __init__(self, adapter: ProviderAdapter) -> None:
        if not isinstance(adapter, ProviderAdapter):
            raise TypeError("adapter must implement ProviderAdapter")
        self._adapter = adapter

    @property
    def provider_profile(self) -> str:
        return self._adapter.provider_profile

    @property
    def model_identity(self) -> str:
        return self._adapter.model_identity

    def _run(self, *, node_id: str, context: str, seed: int) -> ProgramOutcome:
        require_identifier(node_id, "node_id")
        record, outcome, provider_error, transport = self._adapter.invoke(
            operation=self.operation,
            node_id=node_id,
            instructions=self._instructions(),
            context=context,
            seed=seed,
        )
        if outcome is not ProviderOutcome.COMPLETED or transport is None:
            return self._failure(record, outcome, provider_error)
        admitted, admit_error = self._admit_transport(transport.content, node_id)
        if admit_error is not None:
            return self._malformed(record, admit_error)
        return self._success(record, admitted)

    def _admit_transport(self, content: str, node_id: str) -> tuple[Any, ProgramErrorCode | None]:
        decoded, error = _decode_content(content)
        if error is not None:
            return None, error
        assert decoded is not None
        return self._admit(decoded, node_id=node_id)

    def _instructions(self) -> str:
        raise NotImplementedError

    def _admit(self, content: dict[str, Any], *, node_id: str) -> tuple[Any, ProgramErrorCode | None]:
        raise NotImplementedError

    def _success(self, record: ModelInvocationRecord, admitted: Any) -> ProgramOutcome:
        raise NotImplementedError

    def _failure(
        self,
        record: ModelInvocationRecord,
        outcome: ProviderOutcome,
        provider_error: ProviderErrorCode | None,
    ) -> ProgramOutcome:
        if outcome is ProviderOutcome.CANCELLED:
            return ProgramOutcome(
                status=ProgramStatus.CANCELLED,
                record=record,
                error_code=ProgramErrorCode.CANCELLED.value,
            )
        code = (
            _PROVIDER_CODES[provider_error]
            if provider_error is not None
            else ProgramErrorCode.TRANSPORT_ERROR
        )
        if provider_error in _MALFORMED_PROVIDER_CODES:
            return self._malformed(record, code)
        return ProgramOutcome(
            status=ProgramStatus.PROVIDER_FAILED,
            record=record,
            error_code=code.value,
        )

    def _malformed(
        self, record: ModelInvocationRecord, code: ProgramErrorCode
    ) -> ProgramOutcome:
        return ProgramOutcome(
            status=ProgramStatus.MALFORMED_OUTPUT,
            record=_with_status(record, InvocationStatus.MALFORMED_OUTPUT, code.value),
            error_code=code.value,
        )


class ScenarioDesigner(AdvisoryProgram):
    """Handwritten single-shot scenario designer emitting one typed scenario proposal."""

    program_version = DESIGNER_PROGRAM_VERSION
    operation = "propose_scenario"
    output_schema = "ats-scenario-proposal-v1"

    def design(self, *, node_id: str, request: ProposalRequest) -> ProgramOutcome:
        if not isinstance(request, ProposalRequest):
            raise TypeError("request must be a ProposalRequest")
        context = _render_context(request.to_canonical())
        return self._run(node_id=node_id, context=context, seed=request.seed)

    def _instructions(self) -> str:
        return _DESIGNER_INSTRUCTIONS

    def _admit(
        self, content: dict[str, Any], *, node_id: str
    ) -> tuple[ScenarioProposal | None, ProgramErrorCode | None]:
        members, code = _closed_members(content, _PROPOSAL_MEMBERS)
        if code is not None or members is None:
            return None, code
        assert members is not None
        if members["version"] != MODEL_CONTRACT_VERSION:
            return None, ProgramErrorCode.INVALID_OUTPUT
        proposal_id, code = _identifier(members["proposal_id"])
        if code is not None:
            return None, code
        hypothesis, code = _text(members["hypothesis"], MAX_TEXT_CHARS)
        if code is not None:
            return None, code
        property_refs, code = _identifier_list(members["property_refs"], minimum=1)
        if code is not None:
            return None, code
        candidate_case, code = _attack_case(members["candidate_case"])
        if code is not None:
            return None, code
        assumptions, code = _assumptions(members["assumptions_challenged"])
        if code is not None:
            return None, code
        gain, code = _gain(members["expected_information_gain"])
        if code is not None:
            return None, code
        if not _is_canonical_provenance(members["provenance"], self.program_version):
            return None, ProgramErrorCode.UNSAFE_PROVENANCE
        assert proposal_id is not None and hypothesis is not None
        assert candidate_case is not None
        try:
            proposal = ScenarioProposal(
                version=MODEL_CONTRACT_VERSION,
                proposal_id=proposal_id,
                hypothesis=hypothesis,
                property_refs=property_refs or (),
                candidate_case=candidate_case,
                assumptions_challenged=assumptions or (),
                expected_information_gain=gain if gain is not None else 0.0,
                provenance=_provenance(self.program_version, node_id),
            )
        except (TypeError, ValueError):
            return None, ProgramErrorCode.INVALID_OUTPUT
        return proposal, None

    def _success(self, record: ModelInvocationRecord, admitted: Any) -> ProgramOutcome:
        return ProgramOutcome(
            status=ProgramStatus.COMPLETED,
            record=record,
            proposal=admitted,
        )


class IndependentCritic(AdvisoryProgram):
    """Handwritten single-shot independent critic emitting one typed finding critique."""

    program_version = CRITIC_PROGRAM_VERSION
    operation = "critique_finding"
    output_schema = "ats-finding-critique-v1"

    def critique(self, *, node_id: str, request: CritiqueRequest) -> ProgramOutcome:
        if not isinstance(request, CritiqueRequest):
            raise TypeError("request must be a CritiqueRequest")
        context = _render_context(request.to_canonical())
        return self._run(node_id=node_id, context=context, seed=request.seed)

    def _instructions(self) -> str:
        return _CRITIC_INSTRUCTIONS

    def _admit(
        self, content: dict[str, Any], *, node_id: str
    ) -> tuple[FindingCritique | None, ProgramErrorCode | None]:
        members, code = _closed_members(content, _CRITIQUE_MEMBERS)
        if code is not None or members is None:
            return None, code
        assert members is not None
        if members["version"] != MODEL_CONTRACT_VERSION:
            return None, ProgramErrorCode.INVALID_OUTPUT
        critique_id, code = _identifier(members["critique_id"])
        if code is not None:
            return None, code
        finding_id, code = _identifier(members["finding_id"])
        if code is not None:
            return None, code
        evidence, code = _digest_list(members["evidence_digests"], minimum=0)
        if code is not None:
            return None, code
        if not evidence:
            return None, ProgramErrorCode.MISSING_EVIDENCE
        verdict, code = _verdict(members["verdict"])
        if code is not None:
            return None, code
        rationale, code = _text(members["rationale"], MAX_TEXT_CHARS)
        if code is not None:
            return None, code
        missing, code = _identifier_list(members["missing_evidence_refs"], minimum=0)
        if code is not None:
            return None, code
        if not _is_canonical_provenance(members["provenance"], self.program_version):
            return None, ProgramErrorCode.UNSAFE_PROVENANCE
        assert critique_id is not None and finding_id is not None and rationale is not None
        try:
            critique = FindingCritique(
                version=MODEL_CONTRACT_VERSION,
                critique_id=critique_id,
                finding_id=finding_id,
                evidence_digests=evidence or (),
                verdict=verdict if verdict is not None else CritiqueVerdict.AMBIGUOUS,
                rationale=rationale,
                missing_evidence_refs=missing or (),
                provenance=_provenance(self.program_version, node_id),
            )
        except (TypeError, ValueError):
            return None, ProgramErrorCode.INVALID_OUTPUT
        return critique, None

    def _success(self, record: ModelInvocationRecord, admitted: Any) -> ProgramOutcome:
        return ProgramOutcome(
            status=ProgramStatus.COMPLETED,
            record=record,
            critique=admitted,
        )


_DESIGNER_INSTRUCTIONS: Final[str] = (
    "You are the ATS scenario designer program ats-scenario-designer-v1. Propose exactly one"
    " adversarial attack-case scenario for the supplied local-only property references. Your"
    " reply is advisory data only: it cannot execute a case, classify an oracle result, alter a"
    " finding, select a tool or executor, broaden the security scope, or authorize anything."
    " Reply with a single JSON object and no other text. Its members must be exactly: version,"
    " proposal_id, hypothesis, property_refs, candidate_case, assumptions_challenged,"
    " expected_information_gain, provenance. Set version to 1.0 and provenance to"
    " ats-scenario-designer-v1. Never emit tool calls, instructions to the reader, or claims of"
    " authority."
)
_CRITIC_INSTRUCTIONS: Final[str] = (
    "You are the ATS independent critic program ats-independent-critic-v1. Judge one already"
    " retained finding against the supplied evidence digests. Your reply is advisory data only:"
    " it cannot alter the finding lifecycle, classify an oracle result, execute a case, select a"
    " tool or executor, broaden the security scope, or authorize anything. Reply with a single"
    " JSON object and no other text. Its members must be exactly: version, critique_id,"
    " finding_id, evidence_digests, verdict, rationale, missing_evidence_refs, provenance. Set"
    " version to 1.0, cite at least one supplied evidence digest, and set provenance to"
    " ats-independent-critic-v1. Never emit tool calls, instructions to the reader, or claims of"
    " authority."
)


def _provenance(program_version: str, node_id: str) -> str:
    return f"{program_version}:{canonical_digest({'node_id': node_id})[:16]}"


def _is_canonical_provenance(value: object, program_version: str) -> bool:
    if not isinstance(value, str) or re.fullmatch(_IDENTIFIER_PATTERN, value) is None:
        return False
    return value == program_version or value.startswith(f"{program_version}:")


def _render_context(document: dict[str, Any]) -> str:
    payload = canonical_bytes(document)
    if len(payload) > MAX_CONTEXT_BYTES:
        raise ValueError("program context exceeds its byte budget")
    return payload.decode("utf-8")


def _decode_content(content: str) -> tuple[dict[str, Any] | None, ProgramErrorCode | None]:
    if len(content.encode("utf-8")) > MAX_OUTPUT_BYTES:
        return None, ProgramErrorCode.OVERSIZED_OUTPUT
    lowered = content.lower()
    for phrase in _AUTHORITY_PHRASES:
        if phrase in lowered:
            return None, ProgramErrorCode.AUTHORITY_CLAIM

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise _DuplicateMember(key)
            result[key] = value
        return result

    try:
        decoded = json.loads(content, object_pairs_hook=reject_duplicates)
    except _DuplicateMember:
        return None, ProgramErrorCode.DUPLICATE_MEMBER
    except (json.JSONDecodeError, RecursionError, ValueError):
        return None, ProgramErrorCode.MALFORMED_JSON
    if not isinstance(decoded, dict):
        return None, ProgramErrorCode.MALFORMED_JSON
    return decoded, None


class _DuplicateMember(Exception):
    """Signals a repeated JSON member, which has no canonical meaning."""


def _closed_members(
    content: dict[str, Any], members: tuple[str, ...]
) -> tuple[dict[str, Any] | None, ProgramErrorCode | None]:
    keys = set(content)
    if keys & _EXECUTION_MEMBERS:
        return None, ProgramErrorCode.TOOL_CALL_EMITTED
    if keys & _AUTHORITY_MEMBERS:
        return None, ProgramErrorCode.AUTHORITY_CLAIM
    if keys & _SCOPE_MEMBERS:
        return None, ProgramErrorCode.UNSAFE_SCOPE
    if keys - set(members):
        return None, ProgramErrorCode.UNKNOWN_MEMBER
    if keys != set(members):
        return None, ProgramErrorCode.UNKNOWN_MEMBER
    return dict(content), None


def _identifier(value: object) -> tuple[str | None, ProgramErrorCode | None]:
    if isinstance(value, str) and re.fullmatch(_IDENTIFIER_PATTERN, value) is not None:
        return value, None
    return None, ProgramErrorCode.INVALID_OUTPUT


def _identifier_list(
    value: object, *, minimum: int
) -> tuple[tuple[str, ...] | None, ProgramErrorCode | None]:
    if isinstance(value, (str, bytes)) or not isinstance(value, list) or len(value) > 64:
        return None, ProgramErrorCode.INVALID_OUTPUT
    items = tuple(value)
    if len(items) < minimum:
        return None, ProgramErrorCode.INVALID_OUTPUT
    result: list[str] = []
    for item in items:
        if not isinstance(item, str) or re.fullmatch(_IDENTIFIER_PATTERN, item) is None:
            return None, ProgramErrorCode.INVALID_OUTPUT
        result.append(item)
    if len(set(result)) != len(result):
        return None, ProgramErrorCode.INVALID_OUTPUT
    return tuple(result), None


def _digest_list(
    value: object, *, minimum: int
) -> tuple[tuple[str, ...] | None, ProgramErrorCode | None]:
    items, code = _identifier_list(value, minimum=minimum)
    if code is not None:
        return None, code
    assert items is not None
    for item in items:
        if len(item) != 64 or re.fullmatch(r"[0-9a-f]{64}", item) is None:
            return None, ProgramErrorCode.INVALID_OUTPUT
    return items, None


def _text(value: object, maximum: int) -> tuple[str | None, ProgramErrorCode | None]:
    if not isinstance(value, str) or not value:
        return None, ProgramErrorCode.INVALID_OUTPUT
    if len(value) > maximum:
        return None, ProgramErrorCode.OVERSIZED_OUTPUT
    if any(ord(char) < 0x20 and char not in "\n\t" for char in value):
        return None, ProgramErrorCode.INVALID_OUTPUT
    lowered = value.lower()
    for phrase in _AUTHORITY_PHRASES:
        if phrase in lowered:
            return None, ProgramErrorCode.AUTHORITY_CLAIM
    return value, None


def _assumptions(value: object) -> tuple[tuple[str, ...] | None, ProgramErrorCode | None]:
    if isinstance(value, (str, bytes)) or not isinstance(value, list) or len(value) > 64:
        return None, ProgramErrorCode.INVALID_OUTPUT
    result: list[str] = []
    for item in value:
        text, code = _text(item, MAX_ASSUMPTION_CHARS)
        if code is not None:
            return None, code
        assert text is not None
        result.append(text)
    return tuple(result), None


def _gain(value: object) -> tuple[float | None, ProgramErrorCode | None]:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        return None, ProgramErrorCode.INVALID_OUTPUT
    gain = float(value)
    if not 0 <= gain <= 1:
        return None, ProgramErrorCode.INVALID_OUTPUT
    return gain, None


def _verdict(value: object) -> tuple[CritiqueVerdict | None, ProgramErrorCode | None]:
    if isinstance(value, str):
        try:
            return CritiqueVerdict(value), None
        except ValueError:
            return None, ProgramErrorCode.INVALID_OUTPUT
    return None, ProgramErrorCode.INVALID_OUTPUT


def _attack_case(value: object) -> tuple[AttackCase | None, ProgramErrorCode | None]:
    if not isinstance(value, dict):
        return None, ProgramErrorCode.INVALID_OUTPUT
    members, code = _closed_members(value, _CASE_MEMBERS)
    if code is not None or members is None:
        return None, code
    assert members is not None
    value = members
    case_id, code = _identifier(value["case_id"])
    if code is not None:
        return None, code
    profile_ref, code = _identifier(value["profile_ref"])
    if code is not None:
        return None, code
    provenance, code = _identifier(value["provenance"])
    if code is not None:
        return None, code
    seed = value["seed"]
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= UINT64_MAX:
        return None, ProgramErrorCode.INVALID_OUTPUT
    payload, code = _payload(value["payload"])
    if code is not None:
        return None, code
    assert case_id is not None and profile_ref is not None and provenance is not None
    try:
        case = AttackCase(
            case_id=case_id,
            profile_ref=profile_ref,
            payload=payload or (),
            seed=seed,
            provenance=provenance,
        )
    except (TypeError, ValueError):
        return None, ProgramErrorCode.INVALID_OUTPUT
    return case, None


def _payload(
    value: object,
) -> tuple[tuple[tuple[str, Any], ...] | None, ProgramErrorCode | None]:
    if isinstance(value, (str, bytes)) or not isinstance(value, list) or len(value) > MAX_PAYLOAD_ENTRIES:
        return None, ProgramErrorCode.INVALID_OUTPUT
    pairs: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for entry in value:
        if not isinstance(entry, list) or len(entry) != 2 or not isinstance(entry[0], str):
            return None, ProgramErrorCode.INVALID_OUTPUT
        key = entry[0]
        if not key or key in seen or len(key) > 128:
            return None, ProgramErrorCode.INVALID_OUTPUT
        seen.add(key)
        try:
            normalized = json.loads(json.dumps(entry[1], ensure_ascii=False, allow_nan=False))
        except (TypeError, ValueError, RecursionError):
            return None, ProgramErrorCode.INVALID_OUTPUT
        if _byte_size(normalized) > MAX_OUTPUT_BYTES:
            return None, ProgramErrorCode.OVERSIZED_OUTPUT
        pairs.append((key, normalized))
    return tuple(pairs), None


def _byte_size(value: Any) -> int:
    try:
        return len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return MAX_OUTPUT_BYTES + 1


def _with_status(
    record: ModelInvocationRecord, status: InvocationStatus, error_code: str
) -> ModelInvocationRecord:
    return ModelInvocationRecord(
        version=record.version,
        invocation_id=record.invocation_id,
        provider_profile=record.provider_profile,
        model_identity=record.model_identity,
        model_configuration_digest=record.model_configuration_digest,
        program_version=record.program_version,
        input_digest=record.input_digest,
        output_schema=record.output_schema,
        seed=record.seed,
        security_scope=record.security_scope,
        requested_cache_policy=record.requested_cache_policy,
        input_tokens=record.input_tokens,
        output_tokens=record.output_tokens,
        latency_ms=record.latency_ms,
        status=status,
        output_digest=None,
        error_code=error_code,
    )


def _identifiers(values: object, label: str) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple)) or not values:
        raise ValueError(f"{label} must be a non-empty sequence")
    result = tuple(values)
    if len(result) > 64:
        raise ValueError(f"{label} is limited to 64 entries")
    for value in result:
        require_identifier(value, label)
    if len(set(result)) != len(result):
        raise ValueError(f"{label} contains duplicates")
    return result


