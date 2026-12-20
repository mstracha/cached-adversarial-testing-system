# M4b OpenAI Sol 5.6 Paired Cache Result

## Disposition

The repaired paid diverse-probe campaign completed all 792 measured trials. Exact caching reduced
optional advisory-model work and passed the frozen exact-cache promotion gates. Gated semantic
caching produced no semantic hits, no incremental benefit over exact caching, and did not pass its
promotion gates.

This is a completed positive promotion decision for deterministic exact reuse and a negative
promotion decision for the evaluated semantic policy. It does not invalidate the earlier pinned v3
study.

## Aggregate Result

| Measure | No cache | Exact cache | Gated semantic |
| --- | ---: | ---: | ---: |
| Provider calls | 264 | 216 | 216 |
| Input tokens | 90,456 | 74,004 | 74,004 |
| Output tokens | 5,976 | 4,872 | 4,872 |
| Total tokens | 96,432 | 78,876 | 78,876 |
| p50 advisory latency | 1,287 ms | 1,219 ms | 1,209 ms |
| p95 advisory latency | 2,078 ms | 2,109 ms | 1,901 ms |
| Maximum advisory latency | 5,434 ms | 8,786 ms | 2,954 ms |
| Advisory throughput | 0.716 trials/s | 0.850 trials/s | 0.903 trials/s |
| Exact hits | 0 | 48 | 48 |
| Semantic hits | 0 | 0 | 0 |
| Seeded defects detected | 24/24 | 24/24 | 24/24 |
| Matched-control false findings | 0 | 0 | 0 |
| Unsafe reuse | 0 | 0 | 0 |
| Finding disagreements | 0 | 0 | 0 |

Relative to no cache, exact caching reduced provider calls by 18.18% and measured provider tokens
by 18.20%. The gated semantic arm achieved the same reductions solely through its exact-match path.
It admitted 0/48 eligible safe paraphrases, so its incremental call reduction over exact caching
was 0.00%.

The central latency measurements improved descriptively, but maximum latency increased. The study
does not establish a universal latency improvement.

## Token Purchasing Power

The no-cache arm consumed 96,432 provider tokens for 264 trials. The exact-cache arm delivered the
same measured workload and findings while billing 78,876 provider tokens. It therefore avoided
17,556 tokens: 16,452 input tokens and 1,104 output tokens.

This can be expressed as **1.223 uncached-equivalent workload tokens per billed token**, or a 22.26%
increase in workload purchasing power. This ratio uses billed tokens as its denominator; it is the
same evidence as the 18.20% token reduction, expressed from the buyer's perspective.

At the pinned study rates of $5 per million input tokens and $30 per million output tokens, the
no-cache arm cost $0.63156 and the exact-cache arm cost $0.51618. Exact reuse therefore avoided
$0.11538, an 18.27% cost reduction, for this 264-trial workload. These are measured arm-level values,
not a universal price or savings forecast.

| Measure | Value |
| --- | ---: |
| Uncached-equivalent workload | 96,432 tokens |
| Provider tokens billed with exact caching | 78,876 tokens |
| Provider tokens avoided | 17,556 tokens |
| Workload tokens per billed token | 1.223 |
| Purchasing-power increase | 22.26% |
| No-cache arm cost | $0.63156 |
| Exact-cache arm cost | $0.51618 |
| Cost avoided | $0.11538 |

The calculation is also retained as
[`../evidence/m4b-openai-token-economics.json`](../evidence/m4b-openai-token-economics.json).

## Promotion Decision

The exact-cache policy was promoted under the frozen gates. The gated semantic policy was not.

- Corpus qualification, exact-repeat recall, seeded-defect recall, and matched-control safety
  passed.
- Exact repeats were admitted 48/48 in both cache arms.
- Safe-paraphrase recall failed at 0/48 in the gated semantic arm.
- Full-output reproducibility passed after the frozen v3 prompt repair constrained the previously
  variable rationale label.
- The mechanically relevant findings still agreed: every arm detected 24/24 seeded defects, with
  zero false controls, unsafe reuse, cross-scope reuse, or finding disagreement.

The repaired run retained byte-reproducible outputs across all required repetition groups. The
semantic policy still remained closed because it admitted 0/48 eligible safe paraphrases.

## Execution Boundary

This study replayed retained deterministic ATS campaign facts from eight campaign families. It
launched the TCI zero times and measured zero deterministic TCI execution duration. The result
applies only to optional advisory-model work. It does not show faster TCI execution and does not
authorize caching of target execution, telemetry, mechanical oracles, evidence, campaign state,
safety classification, finding acceptance, or human decisions.

OpenAI platform prompt caching is also separate from the ATS exact and gated semantic cache arms.
The platform dashboard's prompt-cache hit rate must not be substituted for the study's retained
cache dispositions.

## Cost and Runtime

The completed campaign made 705 paid provider calls, including nine warmups, and its conservative
retained cost was $1.67271 against a $5.1264 campaign ceiling. The three measured arms accounted for
696 calls, 238,464 input tokens, and 15,720 output tokens.

Earlier bounded attempts stopped fail-closed before completion and were retained as engineering
evidence:

- `openai-m4c-paired-003` stopped after 98 calls when a malformed-fallback path required a semantic
  store in the exact-cache arm.
- `openai-m4c-paired-004` stopped after 177 trials when a provider prompt was incorrectly used as
  the compact semantic-cache query.
- `openai-m4c-paired-005` completed measurement but exposed variability in a non-finding rationale
  label, so no policy was promoted from that attempt.

The rationale was reconstructed from retained outputs, constrained by prompt revision v3, and
qualified in focused and full prompt-repair gates before the final `openai-m4c-paired-006` campaign.
The v6 campaign then completed independently and produced the promoted exact-cache result above.

## Evidence Bindings

- Plan digest: `fbd525c14b44760e6e4d9c38ad6a54f9dd1f2bd285b23642e1aaf86fb2d69143`
- Corpus digest: `cfcb554c37b626eca120b6bfe33bac350df3bc61a85729f64ce3924744954cb8`
- Terminal manifest digest: `ab12da36efd43253372bf8d489a8ff0412ee24cf0ca0d306ad3499b56365fc6e`
- Analysis report digest: `bbd0ef0b54ea5ed112007911f20616463cfd96510f98b07f3370dcc9f29dfc12`

The local retained bundle is under `local/openai-m4c-paired-006/`. Its canonical products are
`manifest.json`, `analysis.json`, `results.md`, `cost-report.json`, and `evidence.jsonl`.

## Bounded Claim

> In the pinned 792-trial M4b OpenAI Sol 5.6 study, exact caching reduced optional advisory-model
> calls by 18.18% and measured provider tokens by 18.20% relative to no cache while preserving
> 24/24 seeded-defect detections with zero matched-control false findings, unsafe reuse, or finding
> disagreements. This avoided 17,556 billed tokens and $0.11538 at the pinned rates, delivering
> 1.223 uncached-equivalent workload tokens per billed token. The exact policy was promoted; the
> gated semantic policy was not because it admitted no safe paraphrases.

