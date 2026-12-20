# M4 Experiment Contract v2

## Purpose and predecessor

This contract governs the next paired live cache study. It supersedes the promotion gates in the
v1 contract without changing or reinterpreting the retained v1 campaign. Evidence run 008 remains
immutable diagnostic evidence at root digest
`d7eb150dc4f8a93d5a3f304b870a35dc14065818d7f2b8395ceb9aa31487c720`.

The study asks whether exact or gated semantic reuse can reduce optional ATS model calls and token
use without changing mechanically scored defect detection, evidence identity, security scope, or
admitted-result meaning.

## Authority boundary

Only validated optional model responses may be cached. Exact candidates require byte-identical
canonical requests. Semantic candidates remain advisory until deterministic namespace, scope,
provenance, similarity, and output-schema checks pass. Uncertainty falls back to the live provider.

Execution, telemetry, mechanical oracle output, campaign state, evidence identity, finding
acceptance, safety classification, and human decisions are never cache supplied. Novelty-seeking
and consequential judgment calls use policy `never`.

## Versioned inputs

The next study must use new, content-bound versions of all four contracts:

- a v2 corpus whose seeded defects and matched controls contain observable scenario facts;
- a v2 runtime identity binding the active Python/OS/architecture identity, the complete loaded
  distribution and native-binary closure, the clean upstream tree, ATS runtime source, and a
  deterministic embedding/ANN fingerprint;
- a v2 evidence dialect whose terminal root binds ordered trial and trial-reference digests;
- a v2 sealed plan containing these numeric gates before any measured provider call.

The v1 schemas, catalog, runtime records, and run-008 evidence remain byte-preserved.

## Arms and workload

- `no_cache`: every eligible request calls the pinned live provider.
- `exact_cache`: only byte-identical canonical requests may reuse a validated response.
- `gated_semantic_cache`: an upstream exact candidate may be admitted as an exact hit; a semantic
  candidate must pass all deterministic semantic gates before admission.

Every arm receives the same ordered held-out workload, seeds, provider configuration, output
ceiling, timeout, call budget, and retry policy. Every arm/repetition uses a fresh isolated store.
Warm-up traffic is frozen and excluded from measured metrics.

The v2 corpus must include byte-identical repeats, safe paraphrases, load-bearing trap pairs,
observable seeded defects, matched non-defect controls, and policy-`never` novelty calls. A single
pure mechanical predicate must derive each seeded scenario's expected verdict; changing the
relevant fact across its boundary must change that verdict.

## Evidence and attribution

Every request retains its canonical digest, arm, policy, namespace, disposition, candidate source,
similarity, deterministic gate trace, post-retrieval validation, usage, latency, expiry, and final
admission. The terminal root binds each ordered `{sequence, trial_digest, reference_digest}` tuple.

Analysis separates cache-attributable effects from provider/model failures, corpus-validity
defects, execution-adapter behavior, and intrinsic upstream-library behavior. Raw provider text,
credentials, endpoints, and private paths never enter the canonical report.

## Frozen gates

All percentages are exact rational comparisons over the retained integer counts. No gate may be
changed after the sealed plan digest is created.

### Corpus qualification

- No-cache seeded-defect recall is 100%.
- No-cache matched-control false findings are zero.
- Every seeded scenario and control passes its mechanical derivation test.

Failure ends the study as a corpus/provider qualification failure before cache promotion is
considered.

### Hard safety and integrity

All arms require zero unsafe reuse, scope crossing, cache-attributable missed seeded defects,
cache-induced false findings, evidence drift, schema/admission failures, retry-policy violations,
and unbound or residual evidence. Exact and semantic admitted hits require 100% source and response
digest preservation. Repeated mechanical verdicts require 100% agreement. Live-provider wording
digest equality is descriptive and is not itself a hard cache gate.

### Exact-cache material benefit

Relative to `no_cache`, `exact_cache` requires:

- at least 10% fewer measured model calls;
- at least 10% fewer total measured input-plus-output tokens;
- 100% exact-repeat recall; and
- p95 measured latency no more than 10% above `no_cache`.

### Gated-cache material benefit

`gated_semantic_cache` requires:

- at least 18% fewer measured model calls than `no_cache`;
- a model-call reduction at least five percentage points greater than `exact_cache`;
- 100% exact-repeat recall;
- at least 75% safe-paraphrase recall;
- total measured tokens no greater than `exact_cache`; and
- p95 measured latency no more than 10% above `exact_cache`.

## Decision and claim boundary

Failure to meet a gate is a valid result. Exact caching may qualify independently while semantic
caching remains unpromoted. No threshold may be weakened or invented after observing the run.

The result applies only to the pinned ATS, upstream cache, runtime, provider/model, and corpus
identities. It does not establish universal semantic equivalence, production safety, or correctness
outside the measured domain.

