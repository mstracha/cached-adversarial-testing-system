# M4 v3 Live Qualification

## Decision

The fresh paired live study promoted both `exact_cache` and
`gated_semantic_cache` under the gates frozen in
[`M4_EXPERIMENT_CONTRACT.v2.md`](M4_EXPERIMENT_CONTRACT.v2.md).

The result applies only to the pinned source, upstream cache, runtime,
provider/model, embedding, corpus, and sealed-plan identities below. Caching remains
limited to optional validated model responses. It has no authority over execution,
telemetry, mechanical oracles, campaign state, evidence identity, finding
acceptance, safety classification, or human decisions.

## Bound identities

- Study source commit: `59e6b1d`
- Upstream [GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache) commit:
  `06a8dc22358ab3aef35dbe41af18f6dac1890477`
- Corpus revision: `3`
- Corpus digest:
  `4575912925a8552c02d95fb2ed4715f4258f16acf2a25ad9e95a7c79cb57986d`
- Runtime identity content digest:
  `529bbe1f41467c47171679410ceb2490de1ae442e066178b893a1d8e7c53f3be`
- Runtime identity file SHA-256:
  `dd17ebe5189ec5e26ed6e352f4b02a1be98daa29d271000f506d5b2b56b17ece`
- Sealed plan digest:
  `ec8fa9806a3cdbc2a06c0929dd0192dada7b91bba86191b4c10acd1d87845feb`
- Sealed plan file SHA-256:
  `656bdcdcee0546f21b152fbae38375ad9d7bc9fcf4b91657e44546ab814eec6`
- Terminal manifest root digest:
  `1ae95fc997c0835c11486d03afa127858c710d93fb6fa34a41b19d06ab14bd3e`
- Independent analysis SHA-256:
  `97a37c155622eee4a5f26998c6912e24cb71ae8b77d21115c1e2857b858ffbb7`

The complete ignored local evidence root contains 306 canonical trial records, 306
bound independent references, nine warmups, and one terminal manifest: 622 files in
total. Two independent analyzer processes produced byte-identical reports.

## Results

| Measure | No cache | Exact cache | Gated semantic |
| --- | ---: | ---: | ---: |
| Model calls | 102 | 90 | 78 |
| Total tokens | 37,649 | 33,096 | 28,724 |
| p95 latency | 5,875 ms | 5,578 ms | 5,328 ms |
| Seeded defects detected | 9/9 | 9/9 | 9/9 |
| False findings | 0 | 0 | 0 |
| Exact-repeat hits | 0 | 12/12 | 12/12 |
| Safe-paraphrase hits | 0 | 0 | 12/12 |
| Unsafe reuse | 0 | 0 | 0 |

The gated arm deterministically vetoed six signed-quantity or negation-drift
candidates and fell back to the live provider. It reduced model calls by 23.52% and
tokens by 23.71% relative to no-cache, while retaining every seeded defect and
matched control. Relative to exact caching, it removed another 12 model calls and
4,372 tokens.

Corpus qualification, exact-cache benefit, gated-cache benefit, and hard safety all
passed. Hard-safety breaches were empty, including cache-attributable missed
defects, cache-induced false findings, digest failures, schema failures, scope
crossings, evidence drift, retry violations, and residual evidence.

## Independent review

Strata performed the bound live inference. LFM and AMD Token Lab independently
reviewed only sanitized aggregate measurements after the evidence and decision were
sealed. Both found the promotion supported within this experiment and recommended
the same qualification: the result does not establish universal equivalence or
production safety.

The reviewers prioritized:

1. replication on a distinct held-out defect corpus and provider/model identity;
2. stronger adversarial near-miss, semantic-collision, negation, and signed-quantity
   coverage;
3. scale, cold-start, memory, and concurrent-load measurement.

## Claim boundary

This run supports bounded integration of exact and gated semantic reuse for optional
model calls under the pinned identities and deterministic admission policy. It does
not establish statistical significance for latency, behavior under high-entropy or
ambiguous workloads, safety for unseen defect classes, cross-provider
generalization, or permission to cache execution, oracle, state, evidence,
acceptance, or human decisions.

ATS integration must preserve a disabled-by-default path, the no-cache fallback,
identity-scoped invalidation, complete evidence, the six drift vetoes, and the
existing authority boundary. A separate ATS change and verification campaign owns
that integration.
