# Cached ATS Architecture

**Author:** Mark Strachan

Language models and synthetic agents assisted with source review, implementation,
analysis, and drafting. Cache admission, evidence identity, mechanical verdicts,
finding acceptance, and publication decisions remain deterministic or human-owned.

## Purpose

Cached ATS is a separately versioned distribution of the Adversarial Testing
System. It preserves ATS execution, evidence, oracle, and review semantics while
allowing validated model responses to be reused when caching is enabled. Caching
is disabled by default and is never required for deterministic operation.

This document describes the cache-specific architectural delta. The underlying
architecture remains defined by the current comprehensive
`AdversarialTestingSystemDesign.md` in the base ATS distribution. Cached ATS
does not redefine that architecture. The older
`IntelligentAdversarialTestingDesign.md` is a historical proposal and is not an
authority for this release.

## Component boundary

The cache is inserted only between the typed model-invocation contract and the
live advisory provider:

```text
ATS advisory program
    -> canonical model request
    -> cache provider adapter
       -> disabled: live provider
       -> exact: exact backend, otherwise live provider
       -> gated semantic: candidate retrieval, deterministic admission,
          otherwise live provider
    -> output-schema validation
    -> non-authoritative advisory result
```

The cache adapter cannot execute a target, alter telemetry, determine a
mechanical oracle, mutate campaign state, establish evidence identity, classify
safety, accept a finding, or represent a human decision.

## Request identity

Every lookup binds the model/provider identity, program and schema identity,
canonical request, ATS task scope, security scope, evidence identity, and cache
policy. Exact reuse requires a byte-identical canonical request digest. Semantic
reuse additionally requires a compatible task scope and trace representation.

The final trace-compatible semantic-cache qualification study (internal study
identifier `M4g`) demonstrated why both constraints matter. An earlier broad
study scoped safe paraphrases too narrowly and generated incompatible source
and target traces, preventing semantic candidates from meeting. The final
trace-compatible study corrected those integration defects without relaxing
admission or moving authority into the cache.

## Backends and policies

`CacheProviderAdapter` exposes three explicit policies:

- `disabled` performs no lookup and calls the provider;
- `exact` permits only an exact validated entry;
- `gated_semantic` permits exact reuse or a semantic candidate that passes all
  deterministic admission checks.

The product supplies a deterministic in-memory exact backend and an injected
semantic-candidate selector. External stores, embedding services, and upstream
semantic-cache implementations are dependencies supplied explicitly by the
operator. They are never silently constructed from ambient credentials.

## Admission and fallback

Candidate retrieval is advisory. ATS owns admission. A reusable entry must have:

- matching namespace and security scope;
- compatible provider, model, program, and output schema identities;
- complete source provenance and response digest;
- an allowed policy and unexpired lifetime;
- a valid similarity value where semantic reuse is requested;
- no critical drift in identifiers, quantities, signs, negation, versions,
  requested actions, or evidence identity; and
- a response that passes the same typed output validation as a live response.

Missing provenance, malformed state, incompatible scope, candidate drift,
backend failure, timeout, or uncertainty causes a cache miss or veto and one
bounded live-provider attempt. Failed or incomplete provider responses are not
inserted.

## Evidence

Every invocation records the requested policy, final disposition, candidate
source when applicable, validation outcome, provider usage, and cache receipt.
A cache hit contributes no provider tokens, but retains the source request and
response digests needed to reconstruct why reuse was admitted.

The cache cannot change the mechanical finding identity. Study promotion
requires agreement across no-cache, exact-cache, and gated-semantic arms, full
seeded-defect recall, zero matched-control false findings, zero unsafe or
cross-scope reuse, and reproducible evidence.

## Failure behavior

The default configuration has no cache state and behaves like vanilla ATS.
Cache corruption or unavailability degrades to a bounded provider attempt rather
than changing deterministic campaign meaning. Provider unavailability remains a
typed advisory failure; it cannot be converted into a successful mechanical
finding by cached prose.

## Qualified trace-compatible study result

The pinned 792-trial trace-compatible semantic-cache qualification study
measured 264 trials per arm across eight ATS campaign families. Gated semantic
caching reduced advisory provider calls from 264 to 144 (45.45%) and measured
provider tokens from 96,195 to 52,422 (45.50%), while preserving all 24/24
seeded-defect detections with zero false findings, unsafe reuse, cross-scope
reuse, or finding disagreement.

These measurements apply only to the frozen advisory workload. They make no
claim about deterministic TCI execution time or arbitrary semantic similarity.

## Versioning and synchronization

Cached ATS records the exact vanilla ATS commit it incorporates. Vanilla changes
arrive through reviewed merge commits. Cache-specific code remains localized to
model invocation contracts, cache adapters, composition, tests, documentation,
and study evidence. Independently useful fixes may be backported to vanilla ATS;
cache policy never is.
