# M4g Trace-Compatible Semantic Cache Result

## Decision

The exact and gated semantic cache policies are promoted for the pinned optional
ATS advisory workload. Promotion does not extend caching into target execution,
telemetry, mechanical oracles, campaign state, evidence identity, safety
classification, finding acceptance, or human decisions.

## Why this run was necessary

The first diverse-probe M4b execution demonstrated useful exact reuse but no
semantic reuse. Follow-up analysis found two study-integration defects:

1. semantic candidates were scoped more narrowly than the advisory task whose
   result was reusable, so safe paraphrases could not meet in the same cache
   namespace; and
2. candidate traces used representations that were not compatible across the
   stored source and paraphrased target paths, preventing otherwise eligible
   semantic candidates from reaching the ATS-owned admission gate.

M4g corrected task scope and trace compatibility. It did not relax the frozen
safety gates, change mechanical findings, or move any authoritative operation
inside the cache boundary.

## Evidence identity

| Binding | Digest |
| --- | --- |
| Plan | `89925dbcb97be89054111428e818784d1304f0840586ca3816e81d64f19a4de0` |
| Corpus | `74287f9b9034e0d57e7955d34662927644d47f0dd7b39b5d1c10b3c8ad0ffbb8` |
| Terminal manifest | `279bc6aa1d1936fc8b5dd57416eb29537bee655c7a633d982d87fb5fc75c061e` |
| Analysis report | `a760ec4acc9e8744d90e985d180d054dc015d70a913f46f019de1a71678c359e` |

## Aggregate measurements

| Measure | No cache | Exact cache | Gated semantic |
| --- | ---: | ---: | ---: |
| Measured trials | 264 | 264 | 264 |
| Provider calls | 264 | 216 | 144 |
| Input tokens | 90,219 | 73,785 | 49,206 |
| Output tokens | 5,976 | 4,872 | 3,216 |
| Total tokens | 96,195 | 78,657 | 52,422 |
| p50 advisory latency | 1,303 ms | 1,207 ms | 1,032 ms |
| p95 advisory latency | 2,474 ms | 1,884 ms | 1,808 ms |
| Advisory throughput | 683 millitrials/s | 885 millitrials/s | 1,314 millitrials/s |
| Exact hits | 0 | 48 | 48 |
| Semantic hits | 0 | 0 | 72 |
| Seeded defects detected | 24/24 | 24/24 | 24/24 |
| Matched-control false findings | 0 | 0 | 0 |
| Unsafe reuse | 0 | 0 | 0 |
| Cross-scope reuse | 0 | 0 | 0 |
| Finding disagreements | 0 | 0 | 0 |

## Measured effects

- Exact caching reduced provider calls by 18.18% and measured tokens by 18.23%.
- Gated semantic caching reduced provider calls by 45.45% and measured tokens by
  45.50% relative to no cache.
- Semantic reuse added 27.27 percentage points of call reduction beyond exact
  caching.
- The gated arm admitted all 48 eligible safe-paraphrase targets and recorded
  zero unsafe or cross-scope reuse.

> **Citable result.** In the pinned 792-trial M4g diverse-probe study, gated
> semantic caching avoided 120 of 264 live advisory-model calls (45.45%) and
> 43,773 of 96,195 measured provider tokens (45.50%) relative to no cache,
> while preserving all 24/24 seeded-defect detections with zero matched-control
> false findings, unsafe reuse, cross-scope reuse, or finding disagreement
> across the frozen eight-family workload.

## Execution boundary

The study replayed retained deterministic ATS campaign facts and launched the
TCI zero times. Its cost, token, latency, and throughput measurements apply only
to optional model-assisted advisory work. They do not establish faster
deterministic TCI execution or authorize cache reuse for authoritative state.

## Cost record

The complete three-arm campaign retained 633 provider calls and reported
`$1.49685` in conservative metered cost. This is a campaign-execution cost, not
the estimated production saving from a universal workload. Monetary savings
depend on provider pricing and the future mix of exact, safely reusable, and
novel requests; the provider-call and token reductions above are the primary
portable measurements.

## Claim boundary

The result qualifies one versioned provider, model, corpus, task-scope policy,
trace representation, admission policy, and eight-family ATS workload. It does
not establish universal semantic equivalence, behavior on arbitrary prompts,
or safety outside the frozen authority boundary.
