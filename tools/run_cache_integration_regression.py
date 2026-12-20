"""Run the deterministic three-mode cached-provider integration regression."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from adversarial_testing.campaign.models import canonical_digest
from adversarial_testing.model.cache_provider import (
    CacheEntry,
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

NODE_ID = "cache-integration-regression-node"
CONTENT = '{"status":"advisory-only","version":"1.0"}'
PRIMARY = "Return one bounded advisory proposal."
PARAPHRASE = "Provide a single bounded advisory proposal."
POLICY_DIGEST = ReviewedInstructionPolicy(
    "checkpoint-authority", "checkpoint-review", ((PRIMARY, PARAPHRASE),)
).digest


@dataclass
class DeterministicProvider:
    calls: int = 0

    @property
    def provider_profile(self) -> str:
        return "deterministic-regression-provider"

    @property
    def model_identity(self) -> str:
        return "deterministic-regression-model"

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
        self.calls += 1
        input_digest = canonical_digest(
            {
                "operation": operation,
                "node_id": node_id,
                "instructions": instructions,
                "context": context,
                "seed": seed,
                "max_output_tokens": max_output_tokens,
            }
        )
        transport = ProviderTransport(CONTENT, 12, 6, "stop", self.model_identity)
        record = ModelInvocationRecord(
            version=MODEL_CONTRACT_VERSION,
            invocation_id=f"inv-{node_id}",
            provider_profile=self.provider_profile,
            model_identity=self.model_identity,
            model_configuration_digest=canonical_digest("regression-configuration"),
            program_version="cache-integration-regression-v1",
            input_digest=input_digest,
            output_schema="ats-scenario-proposal-v1",
            seed=seed,
            security_scope=SecurityScope.LOCAL_ONLY,
            requested_cache_policy=CachePolicy.DISABLED,
            input_tokens=12,
            output_tokens=6,
            latency_ms=1,
            status=InvocationStatus.COMPLETED,
            output_digest=canonical_digest(CONTENT),
            error_code=None,
        )
        return record, ProviderOutcome.COMPLETED, None, transport


class FirstQualifiedCandidate:
    def select(
        self,
        request: CacheRequest,
        candidates: tuple[tuple[str, CacheEntry], ...],
    ) -> CacheSemanticSelection | None:
        del request
        return CacheSemanticSelection(candidates[0][0], POLICY_DIGEST, 0.95) if candidates else None


@dataclass
class ReceiptSink:
    receipts: list[CacheReceipt] = field(default_factory=list)

    def retain(self, receipt: CacheReceipt) -> None:
        self.receipts.append(receipt)


def invoke(adapter: CacheProviderAdapter, *, paraphrase: bool = False) -> ProviderTransport:
    result = adapter.invoke(
        operation="propose_scenario",
        node_id=NODE_ID,
        instructions=PARAPHRASE if paraphrase else PRIMARY,
        context="fixed regression context",
        seed=7,
    )
    record, outcome, error, transport = result
    if (
        outcome is not ProviderOutcome.COMPLETED
        or error is not None
        or transport is None
        or record.status is not InvocationStatus.COMPLETED
    ):
        raise RuntimeError("provider regression did not complete")
    return transport


def main() -> None:
    no_cache_provider = DeterministicProvider()
    no_cache = CacheProviderAdapter(no_cache_provider)
    no_cache_results = (invoke(no_cache), invoke(no_cache))

    exact_provider = DeterministicProvider()
    exact_backend = InMemoryQualifiedCacheBackend()
    exact = CacheProviderAdapter(exact_provider, backend=exact_backend, policy=CachePolicy.EXACT)
    exact_results = (invoke(exact), invoke(exact))

    gated_provider = DeterministicProvider()
    gated_backend = InMemoryQualifiedCacheBackend(FirstQualifiedCandidate())
    sink = ReceiptSink()
    gated = CacheProviderAdapter(
        gated_provider,
        backend=gated_backend,
        evidence_sink=sink,
        policy=CachePolicy.GATED_SEMANTIC,
    )
    gated_results = (invoke(gated), invoke(gated, paraphrase=True))
    receipt = sink.receipts[-1] if len(sink.receipts) == 2 else None
    recorded_selection = (
        isinstance(receipt, GatedCacheReceipt)
        and receipt.selection.source_request_digest == sink.receipts[0].request_digest
        and receipt.selection.policy_digest == POLICY_DIGEST
        and receipt.selection.similarity == 0.95
    )

    all_content = {result.content for result in (*no_cache_results, *exact_results, *gated_results)}
    summary = {
        "authority_boundary_preserved": len(all_content) == 1,
        "exact": {"live_calls": exact_provider.calls, "requests": 2},
        "gated_semantic": {"live_calls": gated_provider.calls, "requests": 2},
        "no_cache": {"live_calls": no_cache_provider.calls, "requests": 2},
        "status": "passed"
        if len(all_content) == 1
        and no_cache_provider.calls == 2
        and exact_provider.calls == 1
        and gated_provider.calls == 1
        and recorded_selection
        else "failed",
    }
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")))
    if summary["status"] != "passed":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
