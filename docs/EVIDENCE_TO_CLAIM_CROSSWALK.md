# Cache evidence-to-claim crosswalk

## Use

This register maps the quantitative and safety-relevant cache claims to retained
evidence. Tables and individual values in a named section inherit the claim ID
for that section. Every citation must preserve the identity and limitation in
the corresponding row.

| Claim ID | Release claim | Primary evidence | Identity binding | Required limitation |
| --- | --- | --- | --- | --- |
| `CACHE-V3-001` | Gated semantic caching reduced live calls from 102 to 78 and measured provider tokens from 37,649 to 28,724, reductions of 23.52% and 23.71%. | `studies/semantic-cache/results/CACHE_BENEFIT_AND_REPLICATION.md`; whitepaper sections 4, 6, and 7 | Corpus `4575912925a8552c02d95fb2ed4715f4258f16acf2a25ad9e95a7c79cb57986d`; plan `ec8fa9806a3cdbc2a06c0929dd0192dada7b91bba86191b4c10acd1d87845feb`; manifest root `1ae95fc997c0835c11486d03afa127858c710d93fb6fa34a41b19d06ab14bd3e`; analysis SHA-256 `97a37c155622eee4a5f26998c6912e24cb71ae8b77d21115c1e2857b858ffbb7` | Pinned optional model workload; not universal cost savings. |
| `CACHE-V3-002` | Measured p95 model-call latency was 5,875 ms without cache and 5,328 ms with gated semantic caching, a descriptive reduction of 547 ms or 9.31%. | Same v3 result; whitepaper sections 6.3 and 7.1 | Same v3 identities | Descriptive only; the study was not powered for statistical significance. |
| `CACHE-V3-003` | Every v3 arm retained 9/9 seeded-defect detections with zero false findings; gated reuse admitted 12/12 eligible safe paraphrases and vetoed all six tested signed-quantity or negation drifts. | Same v3 result; whitepaper sections 4.3, 7.2, and 9 | Same v3 identities | Frozen corpus and gate; not proof of safety for arbitrary prompts or unseen defect classes. |
| `CACHE-M4B-001` | Exact caching reduced calls by 18.18% and tokens by 18.20%, but gated semantic reuse admitted 0/48 eligible safe paraphrases and added no benefit. | `studies/semantic-cache/results/M4B_OPENAI_SOL56_PAIRED_RESULT_2026-12-09.md` | Manifest `ab12da36efd43253372bf8d489a8ff0412ee24cf0ca0d306ad3499b56365fc6e`; report `bbd0ef0b54ea5ed112007911f20616463cfd96510f98b07f3370dcc9f29dfc12` | Retained non-promotion result; must not be replaced by M4g. |
| `CACHE-M4G-001` | Gated semantic caching reduced calls from 264 to 144, avoiding 120 calls or 45.45%. | `studies/semantic-cache/results/M4G_TRACE_COMPATIBLE_RESULT_2026-12-15.md`; whitepaper section 7.3 | Plan `89925dbcb97be89054111428e818784d1304f0840586ca3816e81d64f19a4de0`; corpus `74287f9b9034e0d57e7955d34662927644d47f0dd7b39b5d1c10b3c8ad0ffbb8`; manifest `279bc6aa1d1936fc8b5dd57416eb29537bee655c7a633d982d87fb5fc75c061e`; report `a760ec4acc9e8744d90e985d180d054dc015d70a913f46f019de1a71678c359e` | Advisory source-fact replay only; TCI executed zero times. |
| `CACHE-M4G-002` | Gated semantic caching reduced measured provider tokens from 96,195 to 52,422, avoiding 43,773 tokens or 45.50%. | Same M4g result and packaged analyzer | Same M4g identities | Measured tokens, not a universal currency-cost claim. |
| `CACHE-M4G-003` | Every M4g arm preserved 24/24 seeded-defect detections with zero matched-control false findings, unsafe reuse, cross-scope reuse, or finding disagreement. | Same M4g result and 792-trial evidence | Same M4g identities | Frozen eight-family workload; not universal semantic equivalence. |
| `CACHE-M4G-INTEGRATION-001` | M4g recovered semantic reuse by correcting task-scope and source/target trace compatibility without relaxing the frozen admission gates. | M4g result, “Why this run was necessary” | Same M4g identities | Integration repair, not post hoc weakening of safety criteria. |

## Denominators and exclusions

| Study | Retained population | Benefit denominator | Explicit exclusions or negative results |
| --- | --- | --- | --- |
| ATS v3 | 306 measured trials, 306 bound references, nine warmups, one terminal manifest | 102 measured trials per arm | Warmups are excluded from measured benefit and latency. Corpus repair and benchmark-overfitting risk are disclosed. |
| M4b | 792 measured trials, 264 per arm | 264 trials per arm | Semantic recall was 0/48. Exact caching alone produced the measured savings. |
| M4g | 792 measured trials, 264 per arm | 264 trials per arm | TCI launch count and deterministic TCI duration are both zero. Results apply to optional advisory calls only. |

## Independent M4g reanalysis

The packaged analyzer was rerun from the public study bundle on 2026-12-15. It
reproduced report digest
`a760ec4acc9e8744d90e985d180d054dc015d70a913f46f019de1a71678c359e`
and the aggregate counts above. The resulting analysis file had SHA-256
`f826d353473ba183bfd61d323d67e04eaf48399bca80d053e860958e7157c769`.
The separately rendered Markdown had SHA-256
`c4ceb79aba3dfd68371f1111604ae72e8ed045d88a952e248400a1536c0d6007`.

## Interpretation rules

- Measured values, derived ratios, advisory model output, and proposed future
  work must remain visibly distinct.
- Negative and failed studies remain part of the record.
- Cache benefit means less optional model work for the same measured study
  outcome. It does not mean less deterministic TCI execution.
- No result authorizes caching execution, telemetry, oracles, evidence,
  campaign state, safety judgments, finding acceptance, or human decisions.
