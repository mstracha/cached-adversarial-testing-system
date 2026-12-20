# Cached Adversarial Testing System

The [sanitized public export procedure](docs/PUBLIC_EXPORT.md) preserves the
reviewed product and cache-study package while excluding inherited private
operational history.

This repository is the separately versioned cached ATS distribution. It preserves
the base ATS authority chain while adding exact and gated-semantic reuse around
validated model invocations only. Caching is disabled by default.

The fork baseline, synchronization policy, qualification evidence, and prohibited
cache boundaries are recorded in [`CACHED_VARIANT.md`](CACHED_VARIANT.md). The
cache-specific design is documented in
[`CachedATSArchitecture.md`](docs/design/CachedATSArchitecture.md) and its
[rendered PDF](docs/design/exports/CachedATSArchitecture.pdf). The complete cache
study is available as [maintained Markdown](docs/whitepapers/ATS_SEMANTIC_CACHE_WHITEPAPER.md)
and a [rendered PDF](output/pdf/ats-semantic-cache-whitepaper.pdf).

Adversarial Testing System (ATS) is an evidence-first framework for discovering, reproducing, reducing, and reporting software failures. It combines deterministic test execution and mechanical oracles with durable orchestration and bounded language-model assistance.

The first system under test is the [Teleoperation Command Interpolator](https://github.com/mstracha/teleoperation-command-interpolator). The campaign began with the public v1.0.0 release, exposed an inclusive minimum-message-interval contract discrepancy, and then qualified a corrected v1.0.1 candidate. That project provides a compact numerical, concurrent, and timing-sensitive reference domain for establishing the ATS architecture. A second, materially different system under test remains necessary before the framework is treated as generally validated assurance infrastructure.

## Current status

Version 1.0.0 is the pending first public cached-distribution candidate. It is not
yet tagged or published. It preserves the reviewed base ATS foundation and adds a structural provider protocol, explicit disabled,
exact, and gated-semantic policies, typed cache provenance receipts, a
disabled-by-default provider wrapper, deterministic exact reuse, and a verified
[GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache) composition boundary.

The inherited ATS qualification record includes a production canary that passed
one candidate-profile request through immutable admission, durable campaign
orchestration, the isolated Windows host, deterministic replay, and complete
cleanup. Native characterization exposed an inclusive minimum-message-interval
contract discrepancy in TCI v1.0.0; the corrected candidate and repaired corpus
then passed 33 isolated launches across 11 scenarios. The later cache studies
replayed retained deterministic campaign facts and launched TCI zero times, so
their measured benefit concerns advisory-model work rather than TCI execution.

The deterministic path remains usable without an API key, model, cache, LangGraph,
DSPy, or network connection. Model assistance is typed, schema-validated,
budgeted, and non-authoritative. The runtime can disable caching or select exact
or gated-semantic reuse explicitly. Cache faults and vetoes fall back to one live
provider attempt. The cache may not alter execution, mechanical oracles,
evidence identity, safety classification, finding acceptance, or human decisions.

The product regression runs the same advisory transport through no-cache, exact, and gated-semantic modes. It verifies two live calls without caching and one live call in each cache-enabled mode while preserving identical advisory content. This is an integration regression, not a repeat of the live qualification studies and not a universal semantic-equivalence claim.

```powershell
$env:PYTHONPATH = "$PWD\src"
python tools/run_cache_integration_regression.py
```

## Verified local Jags cache package

The gated-semantic integration uses GatedSemanticCache `0.1.0` from a verified
local wheelhouse. Its [artifact manifest](src/adversarial_testing/model/jags-artifact.json)
binds commit `06a8dc22358ab3aef35dbe41af18f6dac1890477`, source inventory,
wheel bytes, offline requirements, and the Windows x64 CPython 3.12 runtime target.
The package is intentionally not resolved from an ambient index.

Set `$Python` to a dedicated environment and `$WheelhouseRoot` to the approved
read-only wheelhouse, then run the verifier before and after installation:

```powershell
$env:PYTHONPATH = "$PWD\src"
$WheelDir = Join-Path $WheelhouseRoot "wheels"
$JagsWheel = Join-Path $WheelDir "gated_semantic_cache-0.1.0-py3-none-any.whl"
$Manifest = Join-Path $WheelhouseRoot "wheelhouse-manifest.json"
$Requirements = Join-Path $WheelhouseRoot "offline-requirements.txt"
& $Python -B -m adversarial_testing.jags_provenance $JagsWheel $Manifest $Requirements
if ($LASTEXITCODE -ne 0) { throw "Jags wheelhouse verification failed" }
$env:PIP_CONFIG_FILE = 'NUL'
& $Python -m pip --isolated install --no-index --no-cache-dir `
  --find-links $WheelDir --only-binary=:all: --require-hashes -r $Requirements
if ($LASTEXITCODE -ne 0) { throw "Offline Jags installation failed" }
& $Python -B -m adversarial_testing.jags_provenance `
  $JagsWheel $Manifest $Requirements --installed
if ($LASTEXITCODE -ne 0) { throw "Installed Jags verification failed" }
```

`VerifiedJagsRuntime` and `build_jags_provider` then compose the verified runtime,
typed advisory program, reviewed instruction policy, receipt sink, and injected
local embedder. Gated-semantic mode must be enabled explicitly. Standard ATS
operation and deterministic exact caching do not require this wheelhouse. See [NOTICE](NOTICE.md) for
upstream attribution and [Cached ATS architecture](docs/design/CachedATSArchitecture.md)
for the authority boundary.

LangGraph, DSPy, typed probabilistic decision models, semantic caching,
development-agent platforms, and dedicated inference hardware remain bounded
components or deployment choices. The qualified exact and gated-semantic cache
policies are part of this distribution, but the selected runtime policy remains
explicit. None of these components may determine a mechanical oracle result or
safety classification.

## Architectural principles

- Deterministic software owns execution results, numerical predicates, state transitions, and safety classifications.
- Language models may propose scenarios, criticize assumptions, cluster evidence, and draft explanations; they do not decide whether a property passed.
- Every campaign records its software versions, schemas, seeds, configuration, executable identity, and immutable evidence.
- Missing evidence is never interpreted as success.
- Findings must be reproducible and mechanically confirmed before they are presented as defects.
- Human attention is explicitly budgeted and reserved for decisions with material impact.
- Cache state and model availability must not change the meaning of a deterministic campaign.
- The framework remains an ordinary Git project; agent-development systems may contribute through reviewed branches but are not runtime dependencies.

## Repository layout

| Path | Purpose |
|---|---|
| `schemas/` | Versioned JSON Schemas for scenarios, campaigns, properties, and findings |
| `catalogs/` | Machine-readable property catalogs |
| `examples/` | Valid scenario and campaign examples |
| `src/adversarial_testing/` | ATS Core, optional model assistance, orchestration, TCI adapters, evidence, schemas, and CLI |
| `tests/` | Unit, end-to-end, and independent regression coverage |
| `docs/design/` | Current cache-specific architecture, retained historical design material, exports, and documentation tools |
| `docs/operations/` | Acceptance boundary, release evidence, and operating guidance |
| `docs/ATS_FIELD_GUIDE.md` | Short orientation to the implemented system and roadmap |
| `studies/semantic-cache/` | Sanitized final trace-compatible semantic-cache qualification plan, evidence, analyzer, tests, and result (internal study identifier `M4g`) |

## Current design and operating documentation

- [Cached ATS architecture](docs/design/CachedATSArchitecture.md)
- [Implemented ATS v1.0 architecture overview](docs/ATS_ARCHITECTURE_V1.md)
- [Cache evidence-to-claim crosswalk](docs/EVIDENCE_TO_CLAIM_CROSSWALK.md)
- [Documentation build instructions](docs/design/README.md)
- [ATS field guide](docs/ATS_FIELD_GUIDE.md)
- [Changelog](CHANGELOG.md)

The current comprehensive base-system architecture is
`AdversarialTestingSystemDesign.md` in the base ATS distribution. It should be
read together with the cache-specific architecture above.

### Retained historical records

- [Historical v0.3 proposed design](docs/design/IntelligentAdversarialTestingDesign.md)
- [Historical v0.3 HTML edition](docs/design/exports/IntelligentAdversarialTestingDesign.html)
- [Historical v0.3 PDF edition](docs/design/exports/IntelligentAdversarialTestingDesign.pdf)
- [Historical implementation checkpoint](docs/ImplementationCheckpoint.md)
- [M1 acceptance boundary](docs/operations/MODEL_FREE_ACCEPTANCE.md)
- [M1 release evidence](docs/operations/M1_RELEASE_EVIDENCE.md)
- [M2 acceptance boundary](docs/operations/M2_ACCEPTANCE.md)
- [M3a acceptance boundary](docs/operations/M3A_ACCEPTANCE.md)
- [M3a release evidence](docs/operations/M3A_RELEASE_EVIDENCE.md)

## Model-free quickstart

Use Python 3.12 in the locked project environment and a fresh evidence root for every run:

```powershell
$python = ".\.venv\Scripts\python.exe"
$evidence = "..\local\demo-$(Get-Date -Format yyyyMMdd-HHmmss)"

& $python -m adversarial_testing run `
  --campaign examples/model-free/campaign.json `
  --run-id campaign-model-free-m1 `
  --evidence-root $evidence

& $python -m adversarial_testing replay `
  --run-id campaign-model-free-m1 `
  --evidence-root $evidence
```

Run the release checks with the executables from the same locked environment:

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\mypy.exe --strict src/adversarial_testing
git diff --check
```

The schemas and deterministic contracts were established first. LangGraph and DSPy
operate behind the typed advisory boundary, and TCI execution remains controlled by
deterministic admission, process isolation, mechanical validation, and retained
evidence. The packaged final trace-compatible semantic-cache qualification study
(internal identifier `M4g`) measured 792 trials and qualified gated-semantic reuse
for its pinned workload with 45.45% fewer provider calls, 45.50% fewer measured
provider tokens, preserved 24/24 seeded-defect detections, and zero observed unsafe
reuse. This is workload-bounded evidence, not a universal guarantee.

## Assurance boundary

ATS is an experimental software quality-assurance system. It can expose defects, accumulate evidence, and support bounded formal analyses. It cannot prove that arbitrary software is universally correct, certify a physical robot, or replace system-specific hazard analysis and qualified engineering review.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for the incremental review process and [SECURITY.md](SECURITY.md) for reporting security-sensitive findings.

## License

Licensed under the [GNU General Public License version 3](LICENSE). Alternative
commercial licensing is available; see
[`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md).
