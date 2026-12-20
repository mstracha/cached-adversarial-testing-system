"""Fail-open-for-availability cache wrapper for non-authoritative model transport.

The cache may only reuse or retain bounded provider transport. Program admission, execution,
oracles, findings, evidence, and human decisions remain outside this boundary. Cache faults are
recorded as provenance and deterministically fall through to one live provider attempt.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Final, Protocol, runtime_checkable

from adversarial_testing.campaign.models import (
    canonical_digest,
    require_digest,
    require_identifier,
    require_uint64,
)
from adversarial_testing.model.contracts import (
    MODEL_CONTRACT_VERSION,
    CachePolicy,
    InvocationStatus,
    ModelInvocationRecord,
    SecurityScope,
)
from adversarial_testing.model.local_provider import (
    CRITIQUE_SCHEMA_NAME,
    MAX_COMPLETION_TOKENS,
    PROPOSAL_SCHEMA_NAME,
    ProviderAdapter,
    ProviderErrorCode,
    ProviderOutcome,
    ProviderTransport,
)

__all__ = [
    "CacheBackend",
    "CacheEntry",
    "CacheEvidenceSink",
    "CacheLookupDisposition",
    "CacheLookupResult",
    "CacheProviderAdapter",
    "CacheReceipt",
    "CacheRequest",
    "CacheSemanticSelection",
    "GatedCacheReceipt",
    "InMemoryQualifiedCacheBackend",
    "SemanticCandidateSelector",
]

_OUTPUT_SCHEMAS: Final[dict[str, str]] = {
    "propose_scenario": PROPOSAL_SCHEMA_NAME,
    "critique_finding": CRITIQUE_SCHEMA_NAME,
}


class CacheLookupDisposition(str, Enum):
    DISABLED = "disabled"
    EXACT_HIT = "exact_hit"
    GATED_HIT = "gated_hit"
    MISS = "miss"
    VETO = "veto"
    CACHE_FAULT = "cache_fault"


@dataclass(frozen=True, slots=True)
class CacheRequest:
    operation: str
    node_id: str
    output_schema: str
    provider_profile: str
    model_identity: str
    instructions_digest: str
    context_digest: str
    seed: int | None
    max_output_tokens: int

    def __post_init__(self) -> None:
        for value, label in (
            (self.operation, "operation"),
            (self.node_id, "node_id"),
            (self.output_schema, "output_schema"),
            (self.provider_profile, "provider_profile"),
            (self.model_identity, "model_identity"),
        ):
            require_identifier(value, label)
        require_digest(self.instructions_digest, "instructions_digest")
        require_digest(self.context_digest, "context_digest")
        if self.seed is not None:
            require_uint64(self.seed, "seed")
        if (
            isinstance(self.max_output_tokens, bool)
            or not isinstance(self.max_output_tokens, int)
            or not 1 <= self.max_output_tokens <= MAX_COMPLETION_TOKENS
        ):
            raise ValueError("max_output_tokens is outside the provider bound")

    @property
    def digest(self) -> str:
        return canonical_digest(
            {
                "operation": self.operation,
                "node_id": self.node_id,
                "output_schema": self.output_schema,
                "provider_profile": self.provider_profile,
                "model_identity": self.model_identity,
                "instructions_digest": self.instructions_digest,
                "context_digest": self.context_digest,
                "seed": self.seed,
                "max_output_tokens": self.max_output_tokens,
            }
        )


@dataclass(frozen=True, slots=True)
class CacheEntry:
    source_request_digest: str
    source_record: ModelInvocationRecord
    transport: ProviderTransport

    def __post_init__(self) -> None:
        require_digest(self.source_request_digest, "source_request_digest")
        if not isinstance(self.source_record, ModelInvocationRecord):
            raise TypeError("source_record must be a ModelInvocationRecord")
        if self.source_record.status is not InvocationStatus.COMPLETED:
            raise ValueError("cache entry requires completed transport")
        if not isinstance(self.transport, ProviderTransport):
            raise TypeError("transport must be a ProviderTransport")
        if self.source_record.model_identity != self.transport.model_identity:
            raise ValueError("cache entry model identity mismatch")


@dataclass(frozen=True, slots=True)
class CacheSemanticSelection:
    """Bounded evidence for a policy-qualified semantic selection."""

    source_request_digest: str
    policy_digest: str
    similarity: float

    def __post_init__(self) -> None:
        require_digest(self.source_request_digest, "source_request_digest")
        require_digest(self.policy_digest, "policy_digest")
        if (
            isinstance(self.similarity, bool)
            or not isinstance(self.similarity, (int, float))
            or not 0 <= self.similarity <= 1
        ):
            raise ValueError("semantic similarity must be a number between zero and one")


def _bound_gated_selection(
    entry: CacheEntry | None, selection: CacheSemanticSelection | None
) -> CacheSemanticSelection:
    if (
        not isinstance(selection, CacheSemanticSelection)
        or entry is None
        or selection.source_request_digest != entry.source_request_digest
    ):
        raise ValueError("a gated hit requires a selection bound to its source entry")
    CacheSemanticSelection.__post_init__(selection)
    return selection


@dataclass(frozen=True, slots=True)
class CacheLookupResult:
    disposition: CacheLookupDisposition
    entry: CacheEntry | None = None
    selection: CacheSemanticSelection | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.disposition, CacheLookupDisposition):
            raise TypeError("disposition must be a CacheLookupDisposition")
        hit = self.disposition in (
            CacheLookupDisposition.EXACT_HIT,
            CacheLookupDisposition.GATED_HIT,
        )
        if hit != (self.entry is not None):
            raise ValueError("only a cache hit may carry an entry")
        if self.disposition is CacheLookupDisposition.GATED_HIT:
            _bound_gated_selection(self.entry, self.selection)
        elif self.selection is not None:
            raise ValueError("only a gated hit may carry a semantic selection")


@dataclass(frozen=True, slots=True)
class CacheReceipt:
    request_digest: str
    policy: CachePolicy
    disposition: CacheLookupDisposition
    live_fallback: bool
    inserted: bool
    insertion_fault: bool

    def __post_init__(self) -> None:
        require_digest(self.request_digest, "request_digest")
        if not isinstance(self.policy, CachePolicy):
            raise TypeError("policy must be a CachePolicy")
        if not isinstance(self.disposition, CacheLookupDisposition):
            raise TypeError("disposition must be a CacheLookupDisposition")
        for value, label in (
            (self.live_fallback, "live_fallback"),
            (self.inserted, "inserted"),
            (self.insertion_fault, "insertion_fault"),
        ):
            if not isinstance(value, bool):
                raise TypeError(f"{label} must be a bool")
        if self.inserted and (not self.live_fallback or self.insertion_fault):
            raise ValueError("inserted receipt has inconsistent provenance")


@dataclass(frozen=True, slots=True)
class GatedCacheReceipt(CacheReceipt):
    """A served gated hit with independently retained source and policy identity."""

    selection: CacheSemanticSelection

    def __post_init__(self) -> None:
        CacheReceipt.__post_init__(self)
        if (
            not isinstance(self.selection, CacheSemanticSelection)
            or self.policy is not CachePolicy.GATED_SEMANTIC
            or self.disposition is not CacheLookupDisposition.GATED_HIT
            or self.live_fallback
            or self.insertion_fault
            or self.request_digest == self.selection.source_request_digest
        ):
            raise ValueError("semantic selection is only valid on a served gated hit")


@runtime_checkable
class CacheBackend(Protocol):
    def lookup(self, request: CacheRequest, policy: CachePolicy) -> CacheLookupResult: ...

    def insert(self, request: CacheRequest, entry: CacheEntry) -> None: ...


@runtime_checkable
class CacheEvidenceSink(Protocol):
    def retain(self, receipt: CacheReceipt) -> None: ...


@runtime_checkable
class SemanticCandidateSelector(Protocol):
    """Bind a previously qualified source to a reviewed policy and similarity, or decline."""

    def select(
        self,
        request: CacheRequest,
        candidates: tuple[tuple[str, CacheEntry], ...],
    ) -> CacheSemanticSelection | None: ...


class InMemoryQualifiedCacheBackend:
    """Deterministic product backend with an explicitly injected semantic gate.

    Exact reuse is native. Semantic retrieval is disabled unless a selector is injected;
    the selector owns qualification and must bind its selection to the closed candidate set.
    """

    def __init__(self, selector: SemanticCandidateSelector | None = None) -> None:
        if selector is not None and not isinstance(selector, SemanticCandidateSelector):
            raise TypeError("selector must implement SemanticCandidateSelector")
        self._selector = selector
        self._entries: dict[str, CacheEntry] = {}

    def lookup(self, request: CacheRequest, policy: CachePolicy) -> CacheLookupResult:
        exact = self._entries.get(request.digest)
        if exact is not None:
            return CacheLookupResult(CacheLookupDisposition.EXACT_HIT, exact)
        if policy is not CachePolicy.GATED_SEMANTIC or self._selector is None:
            return CacheLookupResult(CacheLookupDisposition.MISS)
        candidates = tuple(sorted(self._entries.items()))
        selected = self._selector.select(request, candidates)
        if not isinstance(selected, CacheSemanticSelection):
            return CacheLookupResult(CacheLookupDisposition.VETO)
        candidate = self._entries.get(selected.source_request_digest)
        if candidate is None:
            return CacheLookupResult(CacheLookupDisposition.VETO)
        return CacheLookupResult(CacheLookupDisposition.GATED_HIT, candidate, selected)

    def insert(self, request: CacheRequest, entry: CacheEntry) -> None:
        if entry.source_request_digest != request.digest:
            raise ValueError("cache entry source request mismatch")
        self._entries.setdefault(request.digest, entry)


class CacheProviderAdapter:
    """Wrap a provider with optional exact or gated-semantic transport reuse."""

    def __init__(
        self,
        adapter: ProviderAdapter,
        *,
        backend: CacheBackend | None = None,
        evidence_sink: CacheEvidenceSink | None = None,
        policy: CachePolicy = CachePolicy.DISABLED,
    ) -> None:
        if not isinstance(adapter, ProviderAdapter):
            raise TypeError("adapter must implement ProviderAdapter")
        if not isinstance(policy, CachePolicy):
            raise TypeError("policy must be a CachePolicy")
        if backend is not None and not isinstance(backend, CacheBackend):
            raise TypeError("backend must implement CacheBackend")
        if evidence_sink is not None and not isinstance(evidence_sink, CacheEvidenceSink):
            raise TypeError("evidence_sink must implement CacheEvidenceSink")
        if policy is not CachePolicy.DISABLED and backend is None:
            raise ValueError("enabled cache policy requires an injected backend")
        self._adapter = adapter
        self._backend = backend
        self._evidence_sink = evidence_sink
        self._policy = policy

    @property
    def provider_profile(self) -> str:
        return self._adapter.provider_profile

    @property
    def model_identity(self) -> str:
        return self._adapter.model_identity

    @property
    def policy(self) -> CachePolicy:
        return self._policy

    def invoke(
        self,
        *,
        operation: str,
        node_id: str,
        instructions: str,
        context: str,
        seed: int | None = None,
        max_output_tokens: int = MAX_COMPLETION_TOKENS,
    ) -> tuple[
        ModelInvocationRecord,
        ProviderOutcome,
        ProviderErrorCode | None,
        ProviderTransport | None,
    ]:
        request = self._request(
            operation=operation,
            node_id=node_id,
            instructions=instructions,
            context=context,
            seed=seed,
            max_output_tokens=max_output_tokens,
        )
        if self._policy is CachePolicy.DISABLED:
            result = self._adapter.invoke(
                operation=operation,
                node_id=node_id,
                instructions=instructions,
                context=context,
                seed=seed,
                max_output_tokens=max_output_tokens,
            )
            self._retain(
                CacheReceipt(
                    request.digest,
                    self._policy,
                    CacheLookupDisposition.DISABLED,
                    True,
                    False,
                    False,
                )
            )
            return result

        lookup = self._lookup(request)
        disposition, entry = lookup.disposition, lookup.entry
        if entry is not None and self._entry_matches(request, disposition, entry):
            record = self._hit_record(request, entry)
            if disposition is CacheLookupDisposition.EXACT_HIT:
                self._retain(
                    CacheReceipt(request.digest, self._policy, disposition, False, False, False)
                )
                return record, ProviderOutcome.COMPLETED, None, entry.transport
            if disposition is CacheLookupDisposition.GATED_HIT and lookup.selection is not None:
                receipt = GatedCacheReceipt(
                    request.digest, self._policy, disposition, False, False, False, lookup.selection
                )
                if self._retain(receipt):
                    return record, ProviderOutcome.COMPLETED, None, entry.transport
            disposition = CacheLookupDisposition.CACHE_FAULT
        elif entry is not None:
            disposition = CacheLookupDisposition.VETO

        record, outcome, error, transport = self._adapter.invoke(
            operation=operation,
            node_id=node_id,
            instructions=instructions,
            context=context,
            seed=seed,
            max_output_tokens=max_output_tokens,
        )
        record = _with_policy(record, self._policy)
        inserted = False
        insertion_fault = False
        if (
            disposition is not CacheLookupDisposition.CACHE_FAULT
            and outcome is ProviderOutcome.COMPLETED
            and transport is not None
            and record.status is InvocationStatus.COMPLETED
        ):
            assert self._backend is not None
            try:
                self._backend.insert(request, CacheEntry(request.digest, record, transport))
                inserted = True
            except Exception:  # noqa: BLE001 - injected cache faults must not alter live output
                insertion_fault = True
        self._retain(
            CacheReceipt(
                request.digest,
                self._policy,
                disposition,
                True,
                inserted,
                insertion_fault,
            )
        )
        return record, outcome, error, transport

    def _request(
        self,
        *,
        operation: str,
        node_id: str,
        instructions: str,
        context: str,
        seed: int | None,
        max_output_tokens: int,
    ) -> CacheRequest:
        output_schema = _OUTPUT_SCHEMAS.get(operation)
        if output_schema is None:
            raise ValueError("unsupported provider operation")
        if not isinstance(instructions, str) or not isinstance(context, str):
            raise TypeError("instructions and context must be strings")
        return CacheRequest(
            operation=operation,
            node_id=node_id,
            output_schema=output_schema,
            provider_profile=self.provider_profile,
            model_identity=self.model_identity,
            instructions_digest=canonical_digest(instructions),
            context_digest=canonical_digest(context),
            seed=seed,
            max_output_tokens=max_output_tokens,
        )

    def _lookup(self, request: CacheRequest) -> CacheLookupResult:
        assert self._backend is not None
        try:
            result = self._backend.lookup(request, self._policy)
            if not isinstance(result, CacheLookupResult):
                raise TypeError("cache backend returned an invalid lookup result")
            if result.disposition is CacheLookupDisposition.GATED_HIT:
                if self._policy is not CachePolicy.GATED_SEMANTIC:
                    raise ValueError("only the gated policy can admit a gated hit")
                selection = _bound_gated_selection(result.entry, result.selection)
                if selection.source_request_digest == request.digest:
                    raise ValueError("a semantic hit must bind a distinct source request")
            elif result.selection is not None:
                raise ValueError("only a gated hit may carry a semantic selection")
            return result
        except Exception:  # noqa: BLE001 - an injected backend is an availability boundary
            return CacheLookupResult(CacheLookupDisposition.CACHE_FAULT)

    def _entry_matches(
        self,
        request: CacheRequest,
        disposition: CacheLookupDisposition,
        entry: CacheEntry,
    ) -> bool:
        record = entry.source_record
        return (
            record.provider_profile == request.provider_profile
            and record.model_identity == request.model_identity
            and record.output_schema == request.output_schema
            and record.security_scope is SecurityScope.LOCAL_ONLY
            and (
                disposition is CacheLookupDisposition.GATED_HIT
                or entry.source_request_digest == request.digest
            )
        )

    def _hit_record(self, request: CacheRequest, entry: CacheEntry) -> ModelInvocationRecord:
        source = entry.source_record
        return ModelInvocationRecord(
            version=MODEL_CONTRACT_VERSION,
            invocation_id=f"inv-{request.node_id[:56]}",
            provider_profile=request.provider_profile,
            model_identity=request.model_identity,
            model_configuration_digest=source.model_configuration_digest,
            program_version=source.program_version,
            input_digest=request.digest,
            output_schema=request.output_schema,
            seed=request.seed,
            security_scope=source.security_scope,
            requested_cache_policy=self._policy,
            input_tokens=0,
            output_tokens=0,
            latency_ms=0,
            status=InvocationStatus.COMPLETED,
            output_digest=canonical_digest(
                {
                    "node_id": request.node_id,
                    "output_schema": request.output_schema,
                    "content_digest": canonical_digest(entry.transport.content),
                }
            ),
            error_code=None,
        )

    def _retain(self, receipt: CacheReceipt) -> bool:
        if self._evidence_sink is None:
            return False
        try:
            self._evidence_sink.retain(receipt)
        except Exception:  # noqa: BLE001 - the caller decides whether a receipt is required
            return False
        return True


def _with_policy(record: ModelInvocationRecord, policy: CachePolicy) -> ModelInvocationRecord:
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
        requested_cache_policy=policy,
        input_tokens=record.input_tokens,
        output_tokens=record.output_tokens,
        latency_ms=record.latency_ms,
        status=record.status,
        output_digest=record.output_digest,
        error_code=record.error_code,
    )
