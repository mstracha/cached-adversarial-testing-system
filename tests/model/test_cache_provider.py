"""Focused contracts for the optional cache-aware provider boundary."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from adversarial_testing.campaign.models import canonical_digest
from adversarial_testing.model.cache_provider import (
    CacheEntry,
    CacheLookupDisposition,
    CacheLookupResult,
    CacheProviderAdapter,
    CacheReceipt,
    CacheRequest,
    CacheSemanticSelection,
    GatedCacheReceipt,
    InMemoryQualifiedCacheBackend,
)
from adversarial_testing.model.contracts import (
    MODEL_CONTRACT_VERSION,
    CachePolicy,
    InvocationStatus,
    ModelInvocationRecord,
    SecurityScope,
)
from adversarial_testing.model.jags_cache import ReviewedInstructionPolicy
from adversarial_testing.model.local_provider import (
    ProviderErrorCode,
    ProviderOutcome,
    ProviderTransport,
)
from adversarial_testing.model.programs import AdvisoryProgram

DIGEST = "a" * 64
NODE_ID = "b" * 64
PRIMARY = "Return one bounded proposal."
PARAPHRASE = "Return a single bounded proposal."
POLICY_DIGEST = ReviewedInstructionPolicy(
    "fixture-authority", "fixture-review", ((PRIMARY, PARAPHRASE),)
).digest


def _record(
    *,
    status: InvocationStatus = InvocationStatus.COMPLETED,
    policy: CachePolicy = CachePolicy.DISABLED,
) -> ModelInvocationRecord:
    completed = status is InvocationStatus.COMPLETED
    return ModelInvocationRecord(
        version=MODEL_CONTRACT_VERSION,
        invocation_id=f"inv-{NODE_ID[:56]}",
        provider_profile="local-provider",
        model_identity="test-model",
        model_configuration_digest=DIGEST,
        program_version="test-provider-v1",
        input_digest=DIGEST,
        output_schema="ats-scenario-proposal-v1",
        seed=7,
        security_scope=SecurityScope.LOCAL_ONLY,
        requested_cache_policy=policy,
        input_tokens=11,
        output_tokens=5,
        latency_ms=2,
        status=status,
        output_digest=DIGEST if completed else None,
        error_code=None if completed else ProviderErrorCode.TRANSPORT_ERROR.value,
    )


def _transport(content: str = '{"version":"1.0"}') -> ProviderTransport:
    return ProviderTransport(content, 11, 5, "stop", "test-model")


def _cache_request(instructions: str) -> CacheRequest:
    return CacheRequest(
        "propose_scenario",
        NODE_ID,
        "ats-scenario-proposal-v1",
        "local-provider",
        "test-model",
        canonical_digest(instructions),
        canonical_digest("bounded context"),
        7,
        4096,
    )


@dataclass
class FakeProvider:
    result: tuple[
        ModelInvocationRecord,
        ProviderOutcome,
        ProviderErrorCode | None,
        ProviderTransport | None,
    ] = field(default_factory=lambda: (_record(), ProviderOutcome.COMPLETED, None, _transport()))
    calls: int = 0

    @property
    def provider_profile(self) -> str:
        return "local-provider"

    @property
    def model_identity(self) -> str:
        return "test-model"

    def invoke(
        self,
        *,
        operation: str,
        node_id: str,
        instructions: str,
        context: str,
        seed: int | None = None,
        max_output_tokens: int = 4096,
    ) -> tuple[
        ModelInvocationRecord,
        ProviderOutcome,
        ProviderErrorCode | None,
        ProviderTransport | None,
    ]:
        del operation, node_id, instructions, context, seed, max_output_tokens
        self.calls += 1
        return self.result


@dataclass
class FakeBackend:
    result: CacheLookupResult = field(
        default_factory=lambda: CacheLookupResult(CacheLookupDisposition.MISS)
    )
    lookup_fault: bool = False
    insert_fault: bool = False
    lookups: list[tuple[CacheRequest, CachePolicy]] = field(default_factory=list)
    inserts: list[tuple[CacheRequest, CacheEntry]] = field(default_factory=list)

    def lookup(self, request: CacheRequest, policy: CachePolicy) -> CacheLookupResult:
        self.lookups.append((request, policy))
        if self.lookup_fault:
            raise RuntimeError("cache unavailable")
        return self.result

    def insert(self, request: CacheRequest, entry: CacheEntry) -> None:
        if self.insert_fault:
            raise RuntimeError("cache unavailable")
        self.inserts.append((request, entry))


@dataclass
class Sink:
    fail: bool = False
    receipts: list[CacheReceipt] = field(default_factory=list)

    def retain(self, receipt: CacheReceipt) -> None:
        if self.fail:
            raise RuntimeError("evidence sink unavailable")
        self.receipts.append(receipt)


def _invoke(
    adapter: CacheProviderAdapter,
) -> tuple[
    ModelInvocationRecord,
    ProviderOutcome,
    ProviderErrorCode | None,
    ProviderTransport | None,
]:
    return adapter.invoke(
        operation="propose_scenario",
        node_id=NODE_ID,
        instructions=PRIMARY,
        context="bounded context",
        seed=7,
    )


def test_cache_policy_declares_gated_semantic_value() -> None:
    assert CachePolicy.GATED_SEMANTIC.value == "gated_semantic"


def test_advisory_program_accepts_structural_provider_protocol() -> None:
    provider = FakeProvider()
    program = AdvisoryProgram(provider)
    assert program.provider_profile == "local-provider"
    assert program.model_identity == "test-model"
    with pytest.raises(TypeError, match="ProviderAdapter"):
        AdvisoryProgram(object())  # type: ignore[arg-type]


def test_disabled_default_preserves_live_provider_behavior() -> None:
    provider, backend, sink = FakeProvider(), FakeBackend(), Sink()
    adapter = CacheProviderAdapter(provider, backend=backend, evidence_sink=sink)
    record, outcome, error, transport = _invoke(adapter)
    assert (record, outcome, error, transport) == provider.result
    assert provider.calls == 1
    assert backend.lookups == [] and backend.inserts == []
    assert sink.receipts[0].disposition is CacheLookupDisposition.DISABLED
    assert sink.receipts[0].policy is CachePolicy.DISABLED


def test_miss_falls_back_once_and_inserts_only_completed_transport() -> None:
    provider, backend, sink = FakeProvider(), FakeBackend(), Sink()
    adapter = CacheProviderAdapter(
        provider,
        backend=backend,
        evidence_sink=sink,
        policy=CachePolicy.EXACT,
    )
    record, outcome, _, transport = _invoke(adapter)
    assert outcome is ProviderOutcome.COMPLETED and transport is not None
    assert record.requested_cache_policy is CachePolicy.EXACT
    assert provider.calls == 1 and len(backend.lookups) == 1 and len(backend.inserts) == 1
    assert backend.inserts[0][1].transport is transport
    assert sink.receipts == [
        CacheReceipt(
            backend.lookups[0][0].digest,
            CachePolicy.EXACT,
            CacheLookupDisposition.MISS,
            True,
            True,
            False,
        )
    ]


@pytest.mark.parametrize(
    ("policy", "disposition"),
    [
        (CachePolicy.EXACT, CacheLookupDisposition.EXACT_HIT),
        (CachePolicy.GATED_SEMANTIC, CacheLookupDisposition.GATED_HIT),
    ],
)
def test_valid_hit_avoids_live_call(
    policy: CachePolicy, disposition: CacheLookupDisposition
) -> None:
    provider = FakeProvider()
    source_request = _cache_request(PARAPHRASE if policy is CachePolicy.GATED_SEMANTIC else PRIMARY)
    entry = CacheEntry(source_request.digest, _record(), _transport("cached content"))
    selection = (
        CacheSemanticSelection(source_request.digest, POLICY_DIGEST, 0.95)
        if policy is CachePolicy.GATED_SEMANTIC
        else None
    )
    backend = FakeBackend(CacheLookupResult(disposition, entry, selection))
    sink = Sink()
    record, outcome, error, transport = _invoke(
        CacheProviderAdapter(provider, backend=backend, evidence_sink=sink, policy=policy)
    )
    assert outcome is ProviderOutcome.COMPLETED and error is None
    assert transport is entry.transport and provider.calls == 0
    assert record.requested_cache_policy is policy
    assert record.input_tokens == 0 and record.output_tokens == 0
    assert record.output_digest == canonical_digest(
        {
            "node_id": NODE_ID,
            "output_schema": "ats-scenario-proposal-v1",
            "content_digest": canonical_digest("cached content"),
        }
    )
    assert sink.receipts[0].disposition is disposition
    assert not sink.receipts[0].live_fallback
    if selection is not None:
        assert isinstance(sink.receipts[0], GatedCacheReceipt)
        assert sink.receipts[0].selection == selection


@pytest.mark.parametrize(
    "lookup",
    [
        CacheLookupResult(CacheLookupDisposition.VETO),
        CacheLookupResult(CacheLookupDisposition.MISS),
    ],
)
def test_veto_and_miss_have_deterministic_live_fallback(lookup: CacheLookupResult) -> None:
    provider, backend = FakeProvider(), FakeBackend(lookup)
    record, outcome, _, _ = _invoke(
        CacheProviderAdapter(provider, backend=backend, policy=CachePolicy.GATED_SEMANTIC)
    )
    assert outcome is ProviderOutcome.COMPLETED
    assert record.requested_cache_policy is CachePolicy.GATED_SEMANTIC
    assert provider.calls == 1 and len(backend.inserts) == 1


def test_cache_fault_falls_back_without_second_cache_operation() -> None:
    provider, backend, sink = FakeProvider(), FakeBackend(lookup_fault=True), Sink()
    record, outcome, _, _ = _invoke(
        CacheProviderAdapter(
            provider,
            backend=backend,
            evidence_sink=sink,
            policy=CachePolicy.EXACT,
        )
    )
    assert outcome is ProviderOutcome.COMPLETED
    assert record.requested_cache_policy is CachePolicy.EXACT
    assert provider.calls == 1 and backend.inserts == []
    assert sink.receipts[0].disposition is CacheLookupDisposition.CACHE_FAULT


def test_exact_policy_rejects_gated_hit_as_cache_fault() -> None:
    provider = FakeProvider()
    backend = FakeBackend(
        CacheLookupResult(
            CacheLookupDisposition.GATED_HIT,
            CacheEntry(DIGEST, _record(), _transport()),
            CacheSemanticSelection(DIGEST, POLICY_DIGEST, 0.95),
        )
    )
    sink = Sink()
    _, outcome, _, _ = _invoke(
        CacheProviderAdapter(
            provider,
            backend=backend,
            evidence_sink=sink,
            policy=CachePolicy.EXACT,
        )
    )
    assert outcome is ProviderOutcome.COMPLETED and provider.calls == 1
    assert backend.inserts == []
    assert sink.receipts[0].disposition is CacheLookupDisposition.CACHE_FAULT


def test_injected_backend_cannot_serve_gated_hit_without_selection() -> None:
    entry = CacheEntry(DIGEST, _record(), _transport("unbound cached content"))
    with pytest.raises(ValueError, match="requires a selection"):
        CacheLookupResult(CacheLookupDisposition.GATED_HIT, entry)

    forged = CacheLookupResult(
        CacheLookupDisposition.GATED_HIT, entry, CacheSemanticSelection(DIGEST, POLICY_DIGEST, 0.95)
    )
    object.__setattr__(forged, "selection", None)
    provider, sink = FakeProvider(), Sink()
    backend = FakeBackend(forged)
    _, _, _, transport = _invoke(
        CacheProviderAdapter(
            provider, backend=backend, evidence_sink=sink, policy=CachePolicy.GATED_SEMANTIC
        )
    )
    assert provider.calls == 1 and transport is provider.result[3]
    assert backend.inserts == []
    assert len(sink.receipts) == 1
    assert sink.receipts[0].disposition is CacheLookupDisposition.CACHE_FAULT
    assert sink.receipts[0].live_fallback


def test_selector_cannot_serve_a_raw_source_digest() -> None:
    class UnboundSelector:
        def select(
            self, request: CacheRequest, candidates: tuple[tuple[str, CacheEntry], ...]
        ) -> str:
            del request
            return candidates[0][0]

    provider, sink = FakeProvider(), Sink()
    backend = InMemoryQualifiedCacheBackend(UnboundSelector())  # type: ignore[arg-type]
    source = _cache_request(PARAPHRASE)
    backend.insert(
        source, CacheEntry(source.digest, _record(), _transport("unbound cached content"))
    )
    adapter = CacheProviderAdapter(
        provider,
        backend=backend,
        evidence_sink=sink,
        policy=CachePolicy.GATED_SEMANTIC,
    )
    _, _, _, transport = _invoke(adapter)
    assert provider.calls == 1 and transport is provider.result[3]
    assert sink.receipts[0].disposition is CacheLookupDisposition.VETO
    assert sink.receipts[0].live_fallback


def test_failed_live_transport_is_never_inserted() -> None:
    provider = FakeProvider(
        (
            _record(status=InvocationStatus.PROVIDER_FAILURE),
            ProviderOutcome.FAILED,
            ProviderErrorCode.TRANSPORT_ERROR,
            None,
        )
    )
    backend, sink = FakeBackend(), Sink()
    record, outcome, error, transport = _invoke(
        CacheProviderAdapter(
            provider,
            backend=backend,
            evidence_sink=sink,
            policy=CachePolicy.EXACT,
        )
    )
    assert outcome is ProviderOutcome.FAILED and error is ProviderErrorCode.TRANSPORT_ERROR
    assert transport is None and record.requested_cache_policy is CachePolicy.EXACT
    assert backend.inserts == [] and not sink.receipts[0].inserted


def test_insertion_and_evidence_faults_never_change_live_result() -> None:
    provider, backend = FakeProvider(), FakeBackend(insert_fault=True)
    sink = Sink(fail=True)
    record, outcome, error, transport = _invoke(
        CacheProviderAdapter(
            provider,
            backend=backend,
            evidence_sink=sink,
            policy=CachePolicy.EXACT,
        )
    )
    assert outcome is ProviderOutcome.COMPLETED and error is None and transport is not None
    assert record.status is InvocationStatus.COMPLETED and provider.calls == 1


def test_enabled_policy_requires_injected_backend() -> None:
    with pytest.raises(ValueError, match="injected backend"):
        CacheProviderAdapter(FakeProvider(), policy=CachePolicy.GATED_SEMANTIC)


def test_in_memory_backend_runs_exact_and_qualified_semantic_paths() -> None:
    class FirstCandidateSelector:
        def select(
            self,
            request: CacheRequest,
            candidates: tuple[tuple[str, CacheEntry], ...],
        ) -> CacheSemanticSelection | None:
            del request
            return (
                CacheSemanticSelection(candidates[0][0], POLICY_DIGEST, 0.95)
                if candidates
                else None
            )

    provider = FakeProvider()
    backend = InMemoryQualifiedCacheBackend(FirstCandidateSelector())
    exact = CacheProviderAdapter(provider, backend=backend, policy=CachePolicy.EXACT)
    first = _invoke(exact)
    second = _invoke(exact)
    assert provider.calls == 1
    assert first[3] == second[3]

    sink = Sink()
    semantic = CacheProviderAdapter(
        provider,
        backend=backend,
        evidence_sink=sink,
        policy=CachePolicy.GATED_SEMANTIC,
    )
    semantic_result = semantic.invoke(
        operation="propose_scenario",
        node_id=NODE_ID,
        instructions=PARAPHRASE,
        context="bounded context",
        seed=7,
    )
    assert provider.calls == 1
    assert semantic_result[3] == first[3]
    assert isinstance(sink.receipts[0], GatedCacheReceipt)
