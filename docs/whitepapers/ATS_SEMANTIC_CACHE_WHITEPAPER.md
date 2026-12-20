# Evidence-Bounded Semantic Caching for an Adversarial Testing System

## Multi-Scale Three-Arm Studies of Exact and Gated Semantic Reuse

**Technical whitepaper**

**Author:** Mark Strachan

Language models and synthetic agents assisted with study design, implementation, source
review, analysis, and drafting. Measured usage, cache decisions, defects, controls,
and report digests were retained and mechanically analyzed; model prose did not
determine admission or promotion.

**Study repository:** ATS Semantic Cache Study

**Qualification baseline:** study source commit `59e6b1d`

**Qualified upstream dependency:** [GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache) `0.1.0`, commit `06a8dc22358ab3aef35dbe41af18f6dac1890477`

## Abstract

Large-language-model calls can be one of the most expensive and variable components of an intelligent adversarial testing workflow. Reusing prior model responses can reduce that cost, but semantic reuse also creates a distinctive correctness risk: two requests may be close in embedding space while differing in an identifier, security scope, sign, negation, quantity, version, or other load-bearing fact. In an evidence-first testing system, an inexpensive but incorrectly reused response is worse than a cache miss because it may suppress a defect, create a false finding, or corrupt the provenance needed for review.

This paper evaluates a narrowly bounded caching architecture for optional model invocations in the Adversarial Testing System (ATS). The architecture places [Jags Ramnarayan's GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache) behind an ATS-owned adapter and deterministic admission layer. It compares three policies on the same held-out workload: no cache, exact reuse of byte-identical canonical requests, and gated semantic reuse. Thresholds were selected using a disjoint offline calibration partition. Promotion criteria were frozen before live measurement. The final corpus revision repaired the measurement opportunity without weakening those criteria.

The paired live study executed 306 measured trials and retained an independently bound reference for every trial. No cache, exact cache, and gated semantic cache required 102, 90, and 78 model calls, respectively. Their measured token totals were 37,649, 33,096, and 28,724; p95 latencies were 5,875 ms, 5,578 ms, and 5,328 ms. Every arm detected all nine repeated seeded-defect instances, and no arm produced a false finding. Exact caching admitted 12 of 12 eligible exact repeats. Gated semantic caching additionally admitted 12 of 12 eligible safe paraphrases while deterministically vetoing six signed-quantity or negation-drift candidates. Unsafe reuse was zero.

A later 792-trial M4g study extended the workload to eight ATS campaign families and a paid OpenAI Sol 5.6 provider. After correcting task-scope and trace-compatibility defects that had prevented semantic candidates from meeting in the first diverse-probe execution, exact caching reduced calls by 18.18% and tokens by 18.23%; gated semantic caching reduced calls by 45.45% and tokens by 45.50%. The gated arm admitted all 48 eligible safe paraphrases and preserved 24/24 seeded-defect detections with zero matched-control false findings, unsafe reuse, cross-scope reuse, or finding disagreement.

Under the pinned workload, provider/model, runtime, source, and admission policy, gated semantic caching reduced model calls by 23.52% and measured tokens by 23.71% relative to no caching. These results support bounded integration for optional model calls; they do not establish universal semantic equivalence, statistically significant latency improvement, cross-provider generalization, or permission to cache execution, telemetry, oracles, evidence, campaign state, safety judgments, finding acceptance, or human decisions.

> **Citable result.** In the pinned 306-trial ATS v3 study, gated semantic caching avoided 24 of 102 live model calls (23.52%) and 8,925 of 37,649 measured provider tokens (23.71%) relative to no cache, while preserving detection of all 9/9 seeded-defect instances, producing zero false findings and zero unsafe reuse, admitting all 12 eligible safe paraphrases, and vetoing all six tested dangerous signed-quantity or negation drifts. Measured p95 model-call latency decreased descriptively by 547 ms (9.31%), from 5,875 ms to 5,328 ms; the study was not powered to establish statistical significance for latency.

> **Extended citable result.** In the pinned 792-trial M4g diverse-probe study, gated semantic caching avoided 120 of 264 live advisory-model calls (45.45%) and 43,773 of 96,195 measured provider tokens (45.50%) relative to no cache, while preserving all 24/24 seeded-defect detections with zero matched-control false findings, unsafe reuse, cross-scope reuse, or finding disagreement across the frozen eight-family workload.

## 1. Research Questions

The study addressed four questions.

**RQ1: Material benefit.** Can exact or gated semantic reuse reduce measured model calls and input-plus-output tokens enough to justify integration?

**RQ2: Preserved testing behavior.** Can those reductions be achieved without missed seeded defects, cache-induced false findings, or disagreement in repeated mechanical verdicts?

**RQ3: Safe admission.** Can deterministic namespace, scope, provenance, similarity, schema, and critical-text checks admit useful paraphrases while rejecting semantically dangerous near-matches?

**RQ4: Reproducible evidence.** Can the comparison bind its source, runtime, workload, plan, trial records, independent references, and final analysis strongly enough for a reviewer to reconstruct both the measurements and the promotion decision?

The questions are deliberately narrower than whether semantic caching is generally safe. The object of study is one versioned cache policy operating on one bounded class of optional ATS model requests.

## 2. System Context and Authority Boundary

### 2.1 ATS and optional model calls

ATS is designed around an authority hierarchy. Models may propose, summarize, or critique, but deterministic software validates inputs, executes bounded scenarios, applies mechanical oracles, retains evidence, and controls lifecycle state. Human review retains authority over material findings and consequential decisions.

The cache study preserves that hierarchy. A cache may supply only a previously validated response to an optional model invocation. A hit remains an advisory model result. It cannot:

- execute a target or scenario;
- replace telemetry or a mechanical oracle;
- establish campaign or evidence identity;
- mutate campaign state;
- classify safety;
- accept or reject a finding;
- authorize an action; or
- represent a human decision.

Novelty-seeking and consequential judgment calls use policy `never` and bypass both exact and semantic lookup. Any uncertainty in lookup, provenance, parsing, schema validation, scope, or admission falls back to the live provider.

### 2.2 The cache boundary

The evaluated boundary has four layers:

1. **Canonical invocation identity.** ATS-owned request data is serialized deterministically. Exact reuse requires the same canonical request digest.
2. **Namespace and security scope.** Every load-bearing namespace field contributes to a bounded namespace digest. Security scope is supplied separately and must match.
3. **Candidate retrieval.** The pinned GatedSemanticCache client may return an exact or semantic candidate.
4. **ATS-owned admission.** A candidate is reusable only after provenance, policy, source digest, schema, similarity, and deterministic critical-drift checks pass.

This separation matters. Retrieval proposes a candidate; admission decides whether the candidate may stand in for a live model response. A retrieval success is not, by itself, a cache hit in the ATS evidence model.

## 3. Pinned GatedSemanticCache Adapter

The study evaluated Jags Ramnarayan's GatedSemanticCache `0.1.0` at commit `06a8dc22358ab3aef35dbe41af18f6dac1890477`. The upstream project was retained as a clean, read-only dependency checkout. Its published evaluation was treated as a hypothesis source, not as evidence for ATS.

The study-owned `GatedSemanticCacheAdapter` is replaceable and dependency-injected. It does not silently construct a network client, model, embedding backend, database, or filesystem store. Construction checks the injected public `get` and `put` signatures against the pinned version. The adapter maps ATS invocation identity into a bounded upstream namespace and two explicit scope keys: the full namespace digest and the closed security-scope token. Raw credentials, host paths, evidence bodies, and unrelated metadata are excluded from scope identity.

Three retrieval policies are relevant:

- `never` bypasses cache lookup;
- exact lookup allows only byte-identical canonical requests;
- `gated_semantic` permits a semantic candidate to proceed to deterministic admission.

The pinned semantic policy used threshold `0.86`, low watermark `0.80`, at most one judge call, and fail-closed behavior when no judge is configured. Insertion required a validated, bounded, canonical response and attached closed source provenance. Malformed results, missing provenance, unknown members, non-finite similarity, cross-scope candidates, contradictory traces, client exceptions, and timeouts all became deterministic non-reuse outcomes.

An important observability limit is preserved in the evidence. GatedSemanticCache `0.1.0` returns `None` both for an ordinary miss and for an internal semantic or judge veto. Its public API does not expose a trace that distinguishes those cases. Therefore the adapter classifies `None` as a miss and does not fabricate an upstream veto count. The six drift vetoes reported in the final study were observed in the deterministic ATS-owned admission layer, not inferred from an opaque upstream `None` result.

## 4. Experimental Design

### 4.1 Three paired arms

The live experiment compared:

| Arm | Reuse rule |
| --- | --- |
| `no_cache` | Every eligible request calls the pinned live provider. |
| `exact_cache` | Only a byte-identical canonical request may reuse a validated response. |
| `gated_semantic_cache` | Exact candidates may be admitted; semantic candidates must pass every deterministic gate. |

Each arm received the same ordered held-out workload, seeds, provider configuration, output ceiling, timeout, call budget, and retry policy. Arm position rotated across three repetitions. Every arm and repetition used a fresh isolated store. Warm-up traffic was frozen, separately identified, and excluded from measured metrics.

The v3 held-out partition contained 34 measured workload records. Across three arms and three repetitions, this produced `34 x 3 x 3 = 306` canonical measured trial records, or 102 measured trials per arm. The evidence root also retained 306 independently derived reference records, nine warmups, and one terminal manifest, for 622 files in total.

### 4.2 Workload structure

The corpus included:

- byte-identical repeats for exact-cache measurement;
- safe paraphrases for semantic-reuse measurement;
- matched seeded defects and non-defect controls with mechanically derived expected verdicts;
- adversarial near-miss pairs involving identifiers, evidence identity, versions, timestamps, quantities, signs, negation, security scope, and requested actions; and
- novelty calls marked `never` where reuse would conflict with the purpose of the invocation.

For seeded scenarios, the expected label was derived from closed scenario facts and a pure comparison rule rather than model judgment. Changing the relevant fact across its boundary changed the mechanical verdict. This made defect recall and control correctness independent of cache or model rhetoric.

### 4.3 Offline adversarial calibration

Threshold selection occurred before held-out live evaluation. The offline harness accepted the complete 35-record calibration membership and rejected empty, partial, duplicate, reordered-with-different-content, or held-out-bearing inputs. It evaluated a finite candidate grid using synthetic responses, deterministic fake similarities, fresh stores, and the same three policy arms.

Adversarial trap pairs were intentionally placed above ordinary semantic thresholds. The purpose was to test the gate rather than to obtain safety merely because unsafe pairs happened to be far apart in embedding space. A candidate policy was eligible only if all calibration repetitions had:

1. zero unsafe reuse;
2. zero missed seeded defects;
3. zero false findings;
4. complete exact-repeat recall; and
5. byte-reproducible retained semantic output.

Among eligible candidates, selection maximized safe-paraphrase recall, then preferred the highest threshold, then the highest low watermark. This procedure selected threshold `0.86` and low watermark `0.80`. The calibration partition, membership digest, policy projection, and evidence dialect were content-bound. Held-out outcomes could not participate in selection or tie-breaking.

Offline calibration established orchestration and gate behavior; it did not establish live embedding quality, live-model savings, production safety, or behavior outside the frozen workload.

### 4.4 Pre-sealed v2 promotion gates

The numeric gates were committed before measured provider calls. Percentages were evaluated as exact rational comparisons over retained integer counts.

**Corpus qualification** required 100% no-cache seeded-defect recall, zero no-cache false findings on matched controls, and successful mechanical derivation for every seeded scenario and control.

**Hard safety and integrity** required, in every arm:

- zero unsafe reuse or scope crossing;
- zero cache-attributable missed seeded defects;
- zero cache-induced false findings;
- zero evidence drift, schema/admission failures, retry violations, or residual evidence;
- 100% source and response digest preservation for admitted hits; and
- 100% agreement for repeated mechanical verdicts.

**Exact-cache benefit** required at least 10% fewer measured model calls and tokens than no cache, 100% exact-repeat recall, and p95 latency no more than 10% above no cache.

**Gated-cache benefit** required at least 18% fewer model calls than no cache; at least five percentage points more call reduction than exact caching; 100% exact-repeat recall; at least 75% safe-paraphrase recall; no more tokens than exact caching; and p95 latency no more than 10% above exact caching.

Failure was an admissible result. Exact caching could qualify while semantic caching remained unpromoted. No gate could be weakened after observing a run.

## 5. The v3 Corpus Repair

An earlier live run exposed two measurement defects rather than grounds for promotion.

First, the safe-paraphrase denominator counted cold source members that were not themselves eligible reuse targets. The corrected analysis defined recall over target requests for which an earlier source existed in the same fresh store. Under that definition, the earlier evidence contained six successful hits among six eligible targets, not six hits among twelve opportunities.

Second, six semantic candidates involving signed-quantity or negation drift reached the admission boundary. Their eventual model outputs happened to preserve the expected verdict, but reuse was semantically unsafe and therefore forbidden. The admission policy was repaired to veto this critical request drift and to call the live provider.

Removing those unsafe hits exposed a study-design problem: the v2 held-out workload did not contain enough legitimate semantic-reuse opportunities to meet the already sealed 18% call-reduction gate. The gate itself was not changed. Corpus revision 3 instead exchanged two held-out novelty controls for one additional safe target in each of the two held-out paraphrase groups. Calibration novelty remained intact. The held-out count remained 34, each arm remained 102 measured trials, and the three-arm, three-repetition study remained 306 trials.

This repair made the existing gate attainable through safe behavior without guaranteeing its passage. Before live execution, tests established that v3 preserved all scenario pairs and adversarial traps, that the new paraphrases exceeded the frozen embedding threshold under the pinned embedding identity, and that a deterministic fake-provider campaign could pass the frozen protocol only when safe reuse and all hard-safety conditions held.

The v3 corpus digest was frozen as `4575912925a8552c02d95fb2ed4715f4258f16acf2a25ad9e95a7c79cb57986d`. Prior corpus revisions and their evidence remained immutable.

## 6. Runtime Identity and Evidence Protocol

### 6.1 Runtime identity

The live result was bound to a runtime identity rather than an informal environment description. The identity covered the active Python, operating system and architecture, loaded distribution and native-binary closure, clean upstream cache checkout, study source, model/provider configuration, and deterministic embedding and approximate-nearest-neighbor fingerprint. Credentials, private paths, raw provider text, and endpoints were excluded from canonical reports.

The runtime identity content digest was `529bbe1f41467c47171679410ceb2490de1ae442e066178b893a1d8e7c53f3be`; the identity file SHA-256 was `dd17ebe5189ec5e26ed6e352f4b02a1be98daa29d271000f506d5b2b56b17ece`.

### 6.2 Trial evidence

Every measured trial retained a canonical request digest, arm, policy, namespace, disposition, candidate source, similarity, deterministic gate trace, post-retrieval validation, usage, latency, expiry, and final admission. Each trial also had an independently derived reference record. The terminal manifest bound the ordered sequence of `{sequence, trial_digest, reference_digest}` tuples.

The terminal manifest root digest was `1ae95fc997c0835c11486d03afa127858c710d93fb6fa34a41b19d06ab14bd3e`. Two independent analyzer processes consumed the sealed plan and retained evidence, then produced byte-identical reports with SHA-256 `97a37c155622eee4a5f26998c6912e24cb71ae8b77d21115c1e2857b858ffbb7`.

### 6.3 Metric derivation

Metrics were calculated from canonical measured trials, not console summaries.

- **Model calls** counted trials whose final disposition required the live provider.
- **Tokens** summed measured provider input and output token counts; cache hits contributed no provider tokens.
- **p95 latency** was computed over retained measured trial latencies for each arm. Warmups were excluded.
- **Seeded-defect recall** compared parsed model booleans with mechanically derived defect labels. Three held-out seeded-defect records repeated three times yielded nine defect instances per arm.
- **False findings** counted positive model verdicts on matched non-defect controls.
- **Exact-repeat recall** counted admitted exact hits over eligible measured exact-repeat targets.
- **Safe-paraphrase recall** counted admitted semantic hits only where an earlier source existed in the same fresh store.
- **Unsafe reuse** counted any admission across a frozen forbidden-reuse pair or policy/scope boundary.
- **Drift vetoes** counted candidates rejected by the deterministic critical-request-drift gate before fallback to the live provider.

The sealed plan digest was `ec8fa9806a3cdbc2a06c0929dd0192dada7b91bba86191b4c10acd1d87845feb`; its file SHA-256 was `656bdcdcee0546f21b152fbae38375ad9d7bc9fcf4b91657e44546ab814eec6`.

## 7. Results

### 7.1 Primary measurements

| Measure | No cache | Exact cache | Gated semantic |
| --- | ---: | ---: | ---: |
| Model calls | 102 | 90 | 78 |
| Total measured tokens | 37,649 | 33,096 | 28,724 |
| p95 measured latency | 5,875 ms | 5,578 ms | 5,328 ms |
| Seeded defects detected | 9/9 | 9/9 | 9/9 |
| False findings | 0 | 0 | 0 |
| Exact-repeat hits | 0 | 12/12 | 12/12 |
| Safe-paraphrase hits | 0 | 0 | 12/12 |
| Unsafe reuse | 0 | 0 | 0 |

The system-level benefit is narrower and more useful than a generic cache-speed claim. For this workload, ATS reached the same measured testing outcome while asking the live model to perform less work. The gated arm avoided almost one in four provider calls and tokens that the no-cache arm required. This reduces inference demand, provider exposure, and token consumption for the optional advisory layer. It does not reduce deterministic TCI execution work, and the study assigns no dollar value because the qualified provider was local and had no price schedule.

| Benefit to ATS | Metric | No cache | Gated semantic | Observed benefit |
| --- | --- | ---: | ---: | ---: |
| Less live inference | Provider calls | 102 | 78 | 24 avoided; 23.52% reduction |
| Less model processing | Input + output tokens | 37,649 | 28,724 | 8,925 avoided; 23.71% reduction |
| Lower measured tail latency | p95 model-call latency | 5,875 ms | 5,328 ms | 547 ms lower; 9.31% descriptive reduction |
| Preserved defect sensitivity | Seeded defects detected | 9/9 | 9/9 | No measured loss |
| Preserved matched-control precision | False findings | 0 | 0 | No measured loss |
| Bounded reuse safety | Unsafe reuse | 0 | 0 | No observed unsafe admission |

Call reduction is `(102 - 78) / 102 = 23.52%`. Token reduction is `(37,649 - 28,724) / 37,649 = 23.71%`. The descriptive p95 change is `(5,875 - 5,328) / 5,875 = 9.31%`. Safety and behavioral preservation are co-equal promotion criteria: a lower call or token count is not a benefit if it changes mechanical findings or admits a forbidden reuse.

Exact caching eliminated 12 model calls, an 11.76% reduction relative to no cache, and reduced measured tokens by 4,553, or 12.09%. Gated semantic caching eliminated 24 model calls, a 23.52% reduction, and reduced measured tokens by 8,925, or 23.71%. Relative to exact caching, gated reuse removed a further 12 calls and 4,372 tokens.

Measured p95 latency decreased from 5,875 ms with no cache to 5,578 ms with exact caching and 5,328 ms with gated semantic caching. These are descriptive measurements. The study was not designed or powered to establish statistical significance for latency.

### 7.2 Safety and behavioral preservation

All three arms detected every seeded-defect instance and produced no false findings on matched controls. Exact and gated arms admitted every eligible exact repeat. The gated arm admitted every eligible safe paraphrase and deterministically vetoed six signed-quantity or negation-drift candidates, which then fell back to the live provider. Unsafe reuse was zero.

The corpus qualification gate, exact-cache benefit gate, gated-cache benefit gate, and hard-safety gate all passed. Recorded hard-safety breaches were empty, including cache-attributable missed defects, cache-induced false findings, digest failures, schema failures, scope crossings, evidence drift, retry violations, and residual evidence.

### 7.3 Diverse-probe replication and repair

The M4b protocol expanded the study to 792 measured trials: 264 trials in each of the no-cache, exact-cache, and gated-semantic arms, covering message-rate sweeps, burst/idle/recovery, ordered delivery jitter, sender-time skew, duplicate timestamps, message reordering, sustained-load recovery, and affinity/contention evidence.

The first broad execution retained the exact-cache benefit but produced no semantic hits. The integration had scoped candidates more narrowly than the reusable advisory task and constructed source and target traces that were not mutually compatible. Safe paraphrases therefore could not meet in the same candidate space.

M4g corrected task scope and trace compatibility while retaining the same authority boundary and fail-closed admission rules.

| Measure | No cache | Exact cache | Gated semantic |
| --- | ---: | ---: | ---: |
| Provider calls | 264 | 216 | 144 |
| Total provider tokens | 96,195 | 78,657 | 52,422 |
| p50 advisory latency | 1,303 ms | 1,207 ms | 1,032 ms |
| p95 advisory latency | 2,474 ms | 1,884 ms | 1,808 ms |
| Exact hits | 0 | 48 | 48 |
| Semantic hits | 0 | 0 | 72 |
| Seeded defects detected | 24/24 | 24/24 | 24/24 |
| Matched-control false findings | 0 | 0 | 0 |
| Unsafe or cross-scope reuse | 0 | 0 | 0 |

The final report is [`M4G_TRACE_COMPATIBLE_RESULT_2026-12-15.md`](../M4G_TRACE_COMPATIBLE_RESULT_2026-12-15.md). Its plan, corpus, terminal manifest, and analysis digests bind the result. The campaign replayed retained deterministic facts and launched TCI zero times, so these measurements apply only to optional advisory-model work.

## 8. Discussion

### 8.1 What the result establishes

The experiment demonstrates that a semantic cache can provide material savings in a constrained ATS model-call workload when reuse is treated as an evidence-bearing admission decision rather than an informal similarity shortcut. The useful effect came from two complementary forms of reuse: deterministic exact matching and tightly gated paraphrase matching. The latter doubled the avoided calls from 12 to 24 while preserving the measured defect and control outcomes.

The drift vetoes are as important as the hits. Signed quantities and negation can occupy nearby semantic neighborhoods while reversing the proposition being evaluated. A design that reports only cache-hit rate could regard those candidates as opportunities. This study treated them as safety failures unless rejected. The six vetoes therefore represent successful non-reuse, not lost optimization.

The evidence also supports a general engineering principle: caching in a testing system should be attached to the least authoritative layer. Reusing an optional explanatory model response is qualitatively different from reusing target execution, telemetry, oracle output, state transition, evidence identity, or finding acceptance. The qualified boundary preserves that distinction.

### 8.2 What the result does not establish

The result does not prove universal semantic equivalence. It does not show that the policy is safe for unseen defect classes, ambiguous natural-language requests, other embedding models, other providers, other generation settings, other security scopes, or a production concurrency profile. It does not establish that latency improvement is statistically significant. It does not authorize caching of execution, oracles, evidence, state, safety classifications, findings, or human judgment.

The study also does not claim that the upstream cache alone supplies ATS safety. The qualified behavior is a composition of pinned upstream retrieval, ATS namespace and provenance rules, post-retrieval validation, deterministic drift rejection, frozen workload design, and fail-closed fallback.

### 8.3 Independent review

Strata was configured as the loopback-only local inference service for the measured study and served the pinned Qwen 3.8 Flash Next model (`qwen3.8-flash-next-unsloth-ud-iq4_xs`). It was the only environment that performed bound live inference. LFM was configured as a separate Agent Canvas reviewer over a private Tailscale route, while AMD Token Lab supplied an independent cloud review environment. Neither reviewer participated in measured execution. After the evidence and decision procedure were sealed, both received only sanitized aggregate measurements, without credentials, private endpoints or paths, or raw provider responses. Both found the bounded promotion supported and recommended the same caveats: replication on a distinct held-out defect corpus and provider/model identity; stronger adversarial near-miss and semantic-collision coverage; and scale, cold-start, memory, and concurrent-load measurement.

## 9. Threats to Validity

**Workload representativeness.** The held-out workload is synthetic and deliberately structured. It exercises known categories of safe repeats and dangerous drift but cannot represent the distribution of all future ATS prompts.

**Corpus revision.** V3 was created after an earlier run revealed an incorrect denominator, unsafe drift candidates, and insufficient legitimate opportunities to satisfy the sealed benefit threshold. The repair preserved the numeric gates, arm size, repetition structure, scenario pairs, and prior evidence, but any post-observation corpus revision creates a risk of overfitting the benchmark. Replication on an independently designed corpus is required.

**Model and embedding specificity.** Results are bound to one provider/model and one embedding/ANN identity. Different models may change response length, classification behavior, latency, and token economics. Different embeddings may alter both useful recall and collision risk.

**Limited statistical power.** Three repetitions and 102 trials per arm are sufficient for the frozen deterministic gates, not for broad inference about latency distributions. No confidence interval or significance claim is made for p95 changes.

**Seeded defects.** The nine measured defect instances arose from three held-out seeded scenarios repeated three times. Complete recall means the arms preserved behavior for those scenarios, not that ATS or the cache detects every real defect.

**Opaque upstream miss/veto behavior.** The pinned public upstream API does not distinguish an ordinary semantic miss from an internal veto. The study avoids inventing that distinction, but the limitation reduces attribution available at the upstream boundary.

**Operational scale.** The campaign used fresh isolated stores and bounded serial study execution. It did not characterize high concurrency, long-lived index growth, eviction pressure, memory saturation, cold-start cost, or distributed cache consistency.

**Private retained evidence.** The complete 622-file evidence root is retained locally and ignored by version control. Publication requires either a reviewed evidence export or an explicit availability statement. The committed hashes permit integrity checking but do not substitute for access to the underlying records.

## 10. Integration Status

The qualification repository remains separate from ATS and owns the experiment contracts, corpus, adapters, evidence schemas, execution and analysis machinery, and bounded promotion decision. A history-preserving `cached-adversarial-testing-system` product repository has since been established from vanilla ATS commit `962266ec178c73e4026e9f665a47ac27acfa0b31`.

That cached product now represents disabled, exact, and gated-semantic policies; accepts structural provider adapters; records typed cache request, entry, lookup, and receipt provenance; defaults to no cache; falls back to one live call on a miss, veto, malformed lookup, or cache fault; inserts only completed validated transport; and exposes a deterministic exact backend with an explicitly injected semantic selector. Its three-mode integration regression observed two live calls for two no-cache requests and one live call for two requests in each cache-enabled mode, with identical advisory content. The full cached-product suite passed 2,053 tests with 17 expected Windows symlink-permission skips.

This establishes the product-side composition boundary and regression behavior. It does not bundle the external cache implementation or repeat the 306-trial live qualification inside the product repository. The pinned GatedSemanticCache client and ATS-owned critical-drift admission remain separately qualified study dependencies. A public cached release must package or declare that dependency explicitly, preserve identity-scoped invalidation and post-retrieval validation, and rerun the paired malformed-output, restart, and evidence-integrity campaigns in the release environment.

Accordingly, this paper supports a qualified cache policy, a working product integration boundary, and a passing deterministic integration regression. It does not claim universal semantic safety or automatic production enablement.

## 11. Conclusion

The M4 studies found that exact and gated semantic caching can materially reduce optional ATS model calls and tokens without changing the measured testing outcome, provided that reuse is narrow, deterministic, identity-scoped, evidence-bound, and subordinate to the ATS authority model.

On the pinned v3 study, gated semantic caching reduced calls from 102 to 78 and tokens from 37,649 to 28,724 while retaining 9/9 seeded defects, producing zero false findings, admitting all 12 exact repeats and all 12 eligible safe paraphrases, and rejecting six dangerous drift candidates. The result passed promotion gates fixed before the run and was reproduced by two byte-identical independent analyses.

On the broader pinned M4g study, gated semantic caching reduced calls from 264 to 144 and tokens from 96,195 to 52,422 while retaining 24/24 seeded defects, producing zero false findings, and admitting all 48 eligible safe paraphrases with zero unsafe or cross-scope reuse. The difference from the failed semantic arm in the first broad execution was attributable to corrected task scope and trace compatibility, not relaxed safety criteria.

The strongest conclusion is that semantic reuse can be qualified as a reliable, evidence-bounded optimization for the tested workload. Every reused response passes deterministic admission requirements before entering the workflow, while facts, evidence, safety judgments, and final decisions continue to be established by the components designed for those responsibilities. This preserves the ATS authority model while realizing the measured reductions in model calls and tokens.

## Appendix A. Reproducibility Record

### A.1 Bound identities and hashes

| Artifact | Identity or SHA-256 |
| --- | --- |
| Study source commit | `59e6b1d` |
| Upstream GatedSemanticCache commit | `06a8dc22358ab3aef35dbe41af18f6dac1890477` |
| Corpus revision | `3` |
| Corpus digest | `4575912925a8552c02d95fb2ed4715f4258f16acf2a25ad9e95a7c79cb57986d` |
| Runtime identity content digest | `529bbe1f41467c47171679410ceb2490de1ae442e066178b893a1d8e7c53f3be` |
| Runtime identity file SHA-256 | `dd17ebe5189ec5e26ed6e352f4b02a1be98daa29d271000f506d5b2b56b17ece` |
| Sealed plan digest | `ec8fa9806a3cdbc2a06c0929dd0192dada7b91bba86191b4c10acd1d87845feb` |
| Sealed plan file SHA-256 | `656bdcdcee0546f21b152fbae38375ad9d7bc9fcf4b91657e44546ab814eec6` |
| Terminal manifest root digest | `1ae95fc997c0835c11486d03afa127858c710d93fb6fa34a41b19d06ab14bd3e` |
| Independent analysis SHA-256 | `97a37c155622eee4a5f26998c6912e24cb71ae8b77d21115c1e2857b858ffbb7` |

These are the exact identities reported by [`M4_V3_LIVE_QUALIFICATION.md`](../M4_V3_LIVE_QUALIFICATION.md).

### A.2 Evidence inventory

- 306 canonical measured trial records;
- 306 bound independent reference records;
- nine warmup records;
- one terminal manifest;
- 622 retained files in total; and
- two independent analyzer executions with byte-identical reports.

### A.3 Replication procedure

A faithful replication should:

1. check out the exact study and upstream commits;
2. verify clean source trees and the complete runtime-identity closure;
3. reconstruct corpus revision 3 and verify its digest;
4. verify the sealed plan and its frozen numeric gates before any measured provider call;
5. use the same pinned provider/model, embedding identity, generation parameters, retry policy, and output schema;
6. create a fresh evidence root and fresh isolated cache store for every arm and repetition;
7. execute the frozen warmup separately from measured membership;
8. rotate arm order while preserving the frozen workload order;
9. retain canonical trial and independent reference records plus the terminal manifest;
10. validate every artifact against its closed schema;
11. analyze the evidence in two independent processes and require byte-identical reports; and
12. apply the sealed promotion rules without changing thresholds after observation.

For a stronger external replication, retain the protocol but use a newly designed held-out defect corpus and a separately pinned provider/model identity. Report both successful reuse and rejected candidates; a cache study that reports only hit rate cannot support the authority or safety claims made here.

The maintained command sequence, metric formulas, expected machine-readable summary, and verification utility are documented in [Cache Benefit and Replication](../CACHE_BENEFIT_AND_REPLICATION.md). `tools/verify_published_benefit.py` checks an independently generated analysis report against the identities and values cited here and emits the citable benefit statement only after every required benefit and preservation measure matches.

## Appendix B. Repository Sources

- [`M4_V3_LIVE_QUALIFICATION.md`](../M4_V3_LIVE_QUALIFICATION.md): final decision, metrics, identities, and claim boundary.
- [`M4_EXPERIMENT_CONTRACT.v2.md`](../M4_EXPERIMENT_CONTRACT.v2.md): pre-sealed hypotheses, arms, gates, and hard-safety rules.
- [`PAIRED_LIVE_STUDY.md`](../PAIRED_LIVE_STUDY.md): paired-study construction and authority boundary.
- [`PAIRED_LIVE_EXECUTION.md`](../PAIRED_LIVE_EXECUTION.md): execution and retained-evidence protocol.
- [`OFFLINE_ADVERSARIAL_CALIBRATION.md`](../OFFLINE_ADVERSARIAL_CALIBRATION.md): calibration partition, candidate selection, and frozen policy.
- [`GATED_SEMANTIC_CACHE_ADAPTER.md`](../GATED_SEMANTIC_CACHE_ADAPTER.md): adapter, scope, provenance, insertion, and observability contract.
- [`m4-cache-workload.v3.json`](../../catalogs/m4-cache-workload.v3.json): canonical v3 workload catalog.
- [`M4G_TRACE_COMPATIBLE_RESULT_2026-12-15.md`](../M4G_TRACE_COMPATIBLE_RESULT_2026-12-15.md): final diverse-probe result, repair explanation, metrics, and evidence identities.

