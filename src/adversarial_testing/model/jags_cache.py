"""Opt-in Jags composition for explicitly reviewed advisory instruction variants."""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Final

from adversarial_testing.campaign.models import canonical_digest, require_digest, require_identifier
from adversarial_testing.jags_provenance import VerifiedJagsRuntime
from adversarial_testing.model.cache_provider import (
    CacheEntry,
    CacheEvidenceSink,
    CacheProviderAdapter,
    CacheRequest,
    CacheSemanticSelection,
    InMemoryQualifiedCacheBackend,
)
from adversarial_testing.model.contracts import CachePolicy, SecurityScope
from adversarial_testing.model.local_provider import ProviderAdapter
from adversarial_testing.model.programs import AdvisoryProgram

_MAX_GROUPS: Final = 32
_MAX_VARIANTS: Final = 8
_MAX_INSTRUCTION_CHARS: Final = 4096
_POLICY_SCHEMA: Final = "cached-ats/reviewed-instructions/1"
_THRESHOLD: Final = 0.86
_CRITICAL: Final = re.compile(
    r"(?<![\w.])[+-]?\d+(?:\.\d+)?(?![\w.])|"
    r"\b(?:no|not|never|without|exclude|excluding|unless|except)\b|n['’]t\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ReviewedInstructionPolicy:
    """Versioned caller-supplied authority and review of allowed instruction variants."""

    authority_id: str
    review_id: str
    groups: tuple[tuple[str, ...], ...]

    def __post_init__(self) -> None:
        require_identifier(self.authority_id, "authority_id")
        require_identifier(self.review_id, "review_id")
        if not isinstance(self.groups, tuple) or not 1 <= len(self.groups) <= _MAX_GROUPS:
            raise ValueError("Supply one to 32 reviewed instruction groups")
        seen: set[str] = set()
        for group in self.groups:
            if not isinstance(group, tuple) or not 2 <= len(group) <= _MAX_VARIANTS:
                raise ValueError("Each group requires two to eight reviewed instruction variants")
            for instructions in group:
                if (
                    not isinstance(instructions, str)
                    or not instructions.strip()
                    or (len(instructions) > _MAX_INSTRUCTION_CHARS)
                ):
                    raise ValueError("Jags instructions must be bounded nonempty text")
                digest = canonical_digest(instructions)
                if digest in seen:
                    raise ValueError("A Jags instruction variant may appear in only one group")
                seen.add(digest)
        object.__setattr__(
            self, "groups", tuple(sorted(tuple(sorted(group)) for group in self.groups))
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "schema_version": _POLICY_SCHEMA,
            "authority_id": self.authority_id,
            "review_id": self.review_id,
            "groups": [list(group) for group in self.groups],
        }

    @classmethod
    def from_canonical(cls, document: object) -> ReviewedInstructionPolicy:
        if (
            not isinstance(document, dict)
            or document.keys() != {"schema_version", "authority_id", "review_id", "groups"}
            or document["schema_version"] != _POLICY_SCHEMA
            or not isinstance(document["groups"], list)
        ):
            raise ValueError("Invalid reviewed instruction policy")
        groups = []
        for group in document["groups"]:
            if not isinstance(group, list):
                raise TypeError("Reviewed instruction groups must be JSON arrays")
            groups.append(tuple(group))
        return cls(
            require_identifier(document["authority_id"], "authority_id"),
            require_identifier(document["review_id"], "review_id"),
            tuple(groups),
        )

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


class _JagsSelector:
    def __init__(
        self,
        runtime: VerifiedJagsRuntime,
        provider: ProviderAdapter,
        program: type[AdvisoryProgram],
        policy: ReviewedInstructionPolicy,
        embedder: Callable[[str], list[float]],
        dimensions: int,
    ) -> None:
        if not callable(embedder):
            raise TypeError("Jags requires an explicitly supplied local embedder")
        if type(dimensions) is not int or not 1 <= dimensions <= 4096:
            raise ValueError("Jags embedding dimensions are outside the allowed range")
        self._variants: dict[str, tuple[tuple[str, str], ...]] = {}
        for group in policy.groups:
            variants = tuple((canonical_digest(text), text) for text in group)
            self._variants.update({digest: variants for digest, _ in variants})
        self._policy_digest = policy.digest
        self._runtime = runtime
        self._provider = provider
        self._admission = program(provider)
        self._embedder = embedder
        self._dimensions = dimensions

    def _embed(self, text: str) -> list[float]:
        vector = self._embedder(text)
        if (
            not isinstance(vector, list)
            or len(vector) != self._dimensions
            or any(type(value) not in (int, float) or not math.isfinite(value) for value in vector)
            or not any(vector)
        ):
            raise ValueError("Local Jags embedder returned an invalid vector")
        return vector

    def _admit_candidate(self, request: CacheRequest, entry: CacheEntry) -> bool:
        record = entry.source_record
        if (
            request.operation != self._admission.operation
            or request.output_schema != self._admission.output_schema
            or request.provider_profile != self._provider.provider_profile
            or request.model_identity != self._provider.model_identity
            or record.provider_profile != request.provider_profile
            or record.model_identity != request.model_identity
            or record.output_schema != request.output_schema
            or record.seed != request.seed
            or record.security_scope is not SecurityScope.LOCAL_ONLY
            or record.model_configuration_digest
            != getattr(self._provider, "model_configuration_digest", None)
        ):
            return False
        if record.input_digest != canonical_digest(
            {
                "node_id": request.node_id,
                "output_schema": request.output_schema,
                "instructions_digest": request.instructions_digest,
                "context_digest": request.context_digest,
                "seed": request.seed,
                "max_output_tokens": request.max_output_tokens,
            }
        ) or record.output_digest != canonical_digest(
            {
                "node_id": request.node_id,
                "output_schema": request.output_schema,
                "content_digest": canonical_digest(entry.transport.content),
            }
        ):
            return False
        admitted, error = self._admission._admit_transport(entry.transport.content, request.node_id)
        return admitted is not None and error is None

    def select(
        self, request: CacheRequest, candidates: tuple[tuple[str, CacheEntry], ...]
    ) -> CacheSemanticSelection | None:
        variants = self._variants.get(request.instructions_digest)
        if variants is None:
            return None
        lookup_text = next(
            text for digest, text in variants if digest == request.instructions_digest
        )
        critical = _CRITICAL.findall(lookup_text.casefold())
        retained = dict(candidates)
        eligible = {}
        for digest, text in variants:
            if (
                digest == request.instructions_digest
                or _CRITICAL.findall(text.casefold()) != critical
            ):
                continue
            # Recompute the full source key with only the reviewed instruction text changed.
            # Context, scope, node, seed, provider, model, and schema keep their exact bindings.
            source = replace(request, instructions_digest=digest)
            source_key = source.digest
            entry = retained.get(source_key)
            if entry is not None and self._admit_candidate(source, entry):
                eligible[source_key] = text
        if not eligible:
            return None

        modules = self._runtime.modules
        api = modules["gated_semantic_cache.api"]
        namespace = "ats-reviewed-advisory"
        judge_policy = api.JudgePolicy(enabled=False)
        cache = api.SemanticCache.from_components(
            namespace=namespace,
            router=modules["gated_semantic_cache.routing.classifier"].default_routing_classifier(),
            exact_cache=modules["gated_semantic_cache.cache.exact_cache"].ExactCache(),
            semantic_store=modules["gated_semantic_cache.cache.semantic_store"].SemanticStore(
                dimension=self._dimensions
            ),
            embedder=self._embed,
            neighbor_judge=None,
            default_judge_policy=judge_policy,
            use_default_llm_judge=False,
        )
        # This store lives for one lookup and receives source identifiers only.
        for key, text in eligible.items():
            cache.put(text, {"source": key}, policy=api.PutPolicy(semantic_mode="always"))
        candidate = cache.get(
            lookup_text,
            semantic_mode="always",
            semantic_threshold=_THRESHOLD,
            semantic_low_watermark=0.80,
        )
        if candidate is None or candidate.source != "semantic_cache":
            return None
        similarity = candidate.similarity
        if (
            type(similarity) not in (int, float)
            or not math.isfinite(similarity)
            or not _THRESHOLD <= similarity <= 1.0
        ):
            return None
        payload = candidate.payload
        if not isinstance(payload, dict) or payload.keys() != {"source"}:
            return None
        selected = payload["source"]
        if not isinstance(selected, str) or selected not in eligible:
            return None
        if candidate.trace.get("neighbor_judge_invoked") or candidate.trace.get(
            "neighbor_judge_calls_used"
        ):
            return None
        return CacheSemanticSelection(selected, self._policy_digest, similarity)


def build_jags_provider(
    provider: ProviderAdapter,
    *,
    runtime: VerifiedJagsRuntime,
    program: type[AdvisoryProgram],
    instruction_policy: ReviewedInstructionPolicy,
    local_embedder: Callable[[str], list[float]],
    dimensions: int,
    evidence_sink: CacheEvidenceSink,
) -> CacheProviderAdapter:
    """Compose gated reuse for one typed program and its unchanged live provider.

    The caller supplies the reviewed equivalences and the record of who approved them.
    The resulting provider should be used by the same program class.
    """
    require_digest(
        getattr(provider, "model_configuration_digest", None), "model_configuration_digest"
    )
    if not isinstance(runtime, VerifiedJagsRuntime) or not isinstance(
        instruction_policy, ReviewedInstructionPolicy
    ):
        raise TypeError("Jags composition requires a verified runtime and reviewed policy")
    if not isinstance(evidence_sink, CacheEvidenceSink):
        raise TypeError("Jags composition requires an explicit cache evidence sink")
    selector = _JagsSelector(
        runtime, provider, program, instruction_policy, local_embedder, dimensions
    )
    return CacheProviderAdapter(
        provider,
        backend=InMemoryQualifiedCacheBackend(selector),
        evidence_sink=evidence_sink,
        policy=CachePolicy.GATED_SEMANTIC,
    )
