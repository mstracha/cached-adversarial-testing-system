# Cache Benefit and Replication

## Final diverse-probe result

> **Citable result.** In the pinned 792-trial M4g diverse-probe study, gated semantic caching avoided 120 of 264 live advisory-model calls (45.45%) and 43,773 of 96,195 measured provider tokens (45.50%) relative to no cache, while preserving all 24/24 seeded-defect detections with zero matched-control false findings, unsafe reuse, cross-scope reuse, or finding disagreement across the frozen eight-family workload.

Exact caching alone reduced calls from 264 to 216 (18.18%) and tokens from 96,195 to 78,657 (18.23%). Gated semantic reuse reduced calls to 144 and tokens to 52,422, adding 27.27 percentage points of call reduction beyond exact reuse. The gated arm admitted all 48 eligible safe-paraphrase targets.

The first broad M4b execution produced no semantic hits because candidates were scoped more narrowly than the reusable advisory task and source/target traces were not mutually compatible. M4g corrected those integration defects without weakening admission or changing the authority boundary. See [M4g Trace-Compatible Semantic Cache Result](M4G_TRACE_COMPATIBLE_RESULT_2026-12-15.md).

M4g replayed retained deterministic ATS facts and launched TCI zero times. Its token, cost, latency, and throughput results concern optional advisory-model work only.

## What benefit did ATS receive?

The cache reduced work performed by ATS's optional advisory model layer while preserving the measured testing outcome. It did not replace target execution, mechanical oracles, evidence, campaign state, safety judgments, finding acceptance, or human decisions.

> **Citable result.** In the pinned 306-trial ATS v3 study, gated semantic caching avoided 24 of 102 live model calls (23.52%) and 8,925 of 37,649 measured provider tokens (23.71%) relative to no cache, while preserving detection of all 9/9 seeded-defect instances, producing zero false findings and zero unsafe reuse, admitting all 12 eligible safe paraphrases, and vetoing all six tested dangerous signed-quantity or negation drifts. Measured p95 model-call latency decreased descriptively by 547 ms (9.31%), from 5,875 ms to 5,328 ms; the study was not powered to establish statistical significance for latency.

This statement may be quoted with attribution to the *Evidence-Bounded Semantic Caching for an Adversarial Testing System* whitepaper and the pinned v3 evidence record. It must retain the words **pinned**, **measured**, and **descriptively**, because the result is bounded to the named workload and is not a universal performance guarantee.

## Metrics and calculations

| Question | Metric | Derivation |
| --- | --- | --- |
| How much live inference was avoided? | Model-call reduction | Count measured trials whose final disposition invoked the provider. `(102 - 78) / 102 = 23.52%`. |
| How much model processing was avoided? | Token reduction | Sum retained provider input and output tokens; cache hits contribute zero provider tokens. `(37,649 - 28,724) / 37,649 = 23.71%`. |
| Did measured tail latency improve? | p95 model-call latency | Nearest-rank p95 over measured trial latencies, excluding warmups. `(5,875 - 5,328) / 5,875 = 9.31%`, a descriptive result only. |
| Was defect sensitivity preserved? | Seeded-defect recall | Mechanically derived expected defects detected: 9/9 in every arm. |
| Were new false findings introduced? | Matched-control false findings | Non-defect controls classified as findings: zero in every arm. |
| Was reuse bounded safely? | Unsafe reuse and drift vetoes | Unsafe admissions: zero. All six tested signed-quantity or negation drifts were vetoed and fell back to the provider. |
| Did useful reuse occur? | Exact and safe-paraphrase recall | Gated arm admitted 12/12 eligible exact repeats and 12/12 eligible safe paraphrases. |

Exact caching alone avoided 12 calls (11.76%) and 4,553 tokens (12.09%) relative to no cache. Gated semantic reuse avoided a further 12 calls and 4,372 tokens relative to exact caching. The benefit therefore came from two complementary mechanisms: deterministic exact reuse and admitted safe-paraphrase reuse.

The study does not convert token reduction to currency because the pinned provider was local and no defensible price schedule applied. It also does not claim a statistically significant latency improvement; three repetitions were selected for the frozen deterministic gates, not for population-level latency inference.

## Evidence binding

- Study source commit: `59e6b1d`
- Upstream [GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache) commit: `06a8dc22358ab3aef35dbe41af18f6dac1890477`
- Corpus digest: `4575912925a8552c02d95fb2ed4715f4258f16acf2a25ad9e95a7c79cb57986d`
- Sealed plan digest: `ec8fa9806a3cdbc2a06c0929dd0192dada7b91bba86191b4c10acd1d87845feb`
- Terminal manifest root: `1ae95fc997c0835c11486d03afa127858c710d93fb6fa34a41b19d06ab14bd3e`
- Independent analysis SHA-256: `97a37c155622eee4a5f26998c6912e24cb71ae8b77d21115c1e2857b858ffbb7`
- Published benefit summary: [`../evidence/m4-v3-cache-benefit-summary.json`](../evidence/m4-v3-cache-benefit-summary.json)

The evidence root contains 306 measured trial records, 306 independent reference records, nine warmups, and one terminal manifest. Two independent analyzer processes produced byte-identical reports.

## Verify retained evidence

After obtaining the reviewed evidence bundle, set repository-relative or absolute paths without modifying the evidence:

```powershell
$Evidence = "C:\path\to\evidence-v3"
$Plan = "C:\path\to\sealed-plan.v3.json"
$Python = ".\.venv\Scripts\python.exe"

& $Python tools\analyze_paired_live_study.py `
  --evidence-dir $Evidence `
  --sealed-plan $Plan `
  --output analysis-a.json

& $Python tools\analyze_paired_live_study.py `
  --evidence-dir $Evidence `
  --sealed-plan $Plan `
  --output analysis-b.json

Get-FileHash analysis-a.json, analysis-b.json -Algorithm SHA256

& $Python tools\verify_published_benefit.py `
  --analysis analysis-a.json `
  --expected docs\evidence\m4-v3-cache-benefit-summary.json
```

The two analyzer hashes must be byte-identical. For the accepted evidence they equal `97a37c155622eee4a5f26998c6912e24cb71ae8b77d21115c1e2857b858ffbb7`. The verifier emits `status: verified` and the citable statement only if identities, arm totals, reductions, defect outcomes, hit counts, vetoes, and hard-safety measures all match.

## Repeat the live experiment

Live repetition requires a clean study checkout, clean pinned upstream checkout, Python 3.12 environment, local provider, local embedding artifacts, a fresh evidence directory, and a newly supplied credential. The host-owned values remain outside version control:

```powershell
$env:PYTHONPATH = "$StudyRoot\src;$UpstreamRoot"

& $Python tools\run_paired_live_study.py `
  --endpoint-host 127.0.0.1 `
  --endpoint-port 8081 `
  --identity-manifest $IdentityManifest `
  --runtime-identity-v2 $RuntimeIdentity `
  --embedding-cache-dir $EmbeddingCache `
  --runtime-config config\paired-live-runtime.v1.json `
  --corpus-revision 3 `
  --preflight-only

$env:ATS_PAIRED_LIVE_CREDENTIAL = [IO.File]::ReadAllText($CredentialFile).Trim()

& $Python tools\run_paired_live_study.py `
  --endpoint-host 127.0.0.1 `
  --endpoint-port 8081 `
  --identity-manifest $IdentityManifest `
  --runtime-identity-v2 $RuntimeIdentity `
  --embedding-cache-dir $EmbeddingCache `
  --runtime-config config\paired-live-runtime.v1.json `
  --corpus-revision 3 `
  --evidence-dir $FreshEvidence

Remove-Item Env:ATS_PAIRED_LIVE_CREDENTIAL
```

Run the two independent analyses and published-benefit verifier afterward. A new live run may legitimately produce different latency or token counts; report the new values rather than forcing them to match. Replication of the original claim means reproducing its method and integrity gates. Exact numerical verification uses the retained original evidence.

## Public GitHub package

The public release should include this document, the whitepaper and PDF, the published benefit-summary JSON, the verifier, the sealed plan, the runtime-identity manifest, and either the reviewed 622-file evidence bundle or an explicit evidence-availability statement. Release CI should analyze the bundle twice, compare report hashes, and run the verifier. This turns the quoted benefit into a checkable claim rather than a prose-only assertion.

## Earlier diverse-probe execution

The accepted result above is the v3 study. M4b is a separate, larger protocol covering 88 records
from eight ATS campaign families, three cache arms, and three repetitions.

The pinned OpenAI Sol 5.6 campaign completed 792 measured trials. Exact caching reduced optional
advisory-model calls by 18.18% and measured provider tokens by 18.20%, preserving 24/24 seeded-defect
detections with zero matched-control false findings, unsafe reuse, or finding disagreement. The
gated semantic arm produced no semantic hits, admitted 0/48 eligible safe paraphrases, and provided
no incremental reduction over exact caching. The repaired exact policy passed the frozen promotion
gates; the semantic policy did not because it failed paraphrase recall.

For the 264-trial exact-cache arm, the same workload that consumed 96,432 provider tokens without a
cache consumed 78,876 billed tokens with exact reuse. The cache avoided 17,556 tokens and delivered
1.223 uncached-equivalent workload tokens per billed token, a 22.26% increase in token purchasing
power. At the pinned $5/million input and $30/million output rates, arm cost fell from $0.63156 to
$0.51618, avoiding $0.11538 (18.27%). See the linked M4b result and machine-readable economics record
for the bounded calculation.

The initial M4b result does not replace the v3 or corrected M4g results. It shows that deterministic exact reuse remained useful on the more diverse paid workload and records the failed semantic configuration that motivated the task-scope and trace-compatibility investigation. See
[`M4B_OPENAI_SOL56_PAIRED_RESULT_2026-12-09.md`](M4B_OPENAI_SOL56_PAIRED_RESULT_2026-12-09.md)
for the measurements, gate disposition, cost, evidence bindings, and bounded claim.

M4b launched the TCI zero times and replayed retained campaign facts. Its latency and token results
therefore apply only to optional model-assisted advisory work, not deterministic TCI execution.
