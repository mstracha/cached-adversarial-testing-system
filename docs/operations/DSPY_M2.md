# DSPy M2 Operations

## Boundary

The `adversarial_testing.optimization` package is the only DSPy-enabled source boundary. It adapts
the integrated TASK-008/TASK-009 typed advisory programs (scenario designer and independent critic)
into real `dspy.Signature` and `dspy.Module` objects and compiles them with an explicitly configured
`dspy.MIPROv2` (DSPy 3.5, locked in `pyproject.toml`/`uv.lock`). It cannot execute a case, call a
tool, choose an executor, classify oracle truth, mutate or accept a finding, broaden the security
scope, or authorize anything. ATS Core stays deterministic and is never imported by this package.

DSPy is advisory. Every DSPy reply is converted through the existing typed validators in
`optimization/dspy_programs.py` before it becomes a `ScenarioProposal` or `FindingCritique`. Model
content is untrusted: unknown output members are dropped by the adapter, and any reply that
references an unapproved profile/property, cites evidence outside the request, drifts from the
seeded case identity, or fails canonical validation is rejected with a closed disposition code.

## Advisory authority and the model boundary

- `designer_signature()` / `critic_signature()` declare the only permitted inputs and outputs.
  There are no tool, execution, or oracle fields in either signature.
- `DspyScenarioDesigner` / `DspyIndependentCritic` are `dspy.Module` subclasses. Their outcomes are
  `DspyProgramOutcome` values carrying either a typed record or one closed
  `DspyProgramErrorCode` (`cancelled`, `provider_failure`, `malformed_output`, `invalid_output`,
  `budget_exhausted`). No raw model text escapes the outcome.
- `build_dspy_lm(config, engine=...)` constructs the `dspy.BaseLM`. It requires an injected engine:
  ambient provider discovery, credential reads, endpoint lookups, caching (`cache=False`), and
  automatic retry (`num_retries=0`) are all prohibited. Tests inject fake DSPy language models;
  verification never contacts a live provider.
- `build_optimizer(config, metric=..., lm=...)` constructs the real `dspy.MIPROv2` with `auto=None`
  so candidate/trial ceilings are exactly as configured, `num_threads`, `max_errors`, demo counts,
  `seed`, and `init_temperature` taken from the injected config, `log_dir=None`, and
  `track_stats=False`.

## Split isolation (sealed evaluation lifecycle)

`CorpusProvider` is the only corpus gateway and it records every split it opens.

1. Compilation reads `train` only for demonstration/optimization data and `development` only for
   candidate selection. `accessed_splits` after `compile_programs(...)` is exactly
   `("train", "development")`.
2. The `test` split cannot be opened, enumerated, summarized, or derived from during compilation or
   candidate selection. `CorpusProvider.test(permit)` raises `sealed_test_access` unless the exact
   `EvaluationPermit` issued by a completed compilation is presented, and the permit is bound to the
   corpus manifest, train digest, development digest, program identity, and optimizer digest.
3. Only `evaluate_held_out(...)` — an explicit post-compilation operation — may consume test
   records, and it re-checks manifest, config, program, prompt, model, seed, and budget identities
   before doing so. A forged or foreign permit is rejected.

## Deterministic objective and improvement gate

`objective.ObjectiveVector` is a bounded vector of exact integer `Metric` numerators/denominators
over five dimensions: `useful_proposal_yield`, `seeded_mechanism_coverage`, `critic_calibration`
(maximized) and `false_proposal_burden`, `human_review_burden` (minimized). There is no opaque
floating scalar and no oracle-truth term: the objective measures proposal usefulness and
reproducible criticism only.

`compare_objectives(baseline, candidate, gate=...)` produces a closed
`ImprovementDisposition` (`improved`, `tied`, `regressed`, `insufficient`, `not_comparable`) with
deterministic tie-breaking in `METRIC_ORDER`. `ImprovementGate` is conservative and integer-valued:
`minimum_gain` (≥ 1 total numerator gain across maximized axes), `maximum_regression` per axis, and
`maximum_review_burden_growth`. Ties, regressions, below-gate gains, mismatched denominators, or
missing evidence are never reported as improvement. The same gate is bound into the artifact and
held-out comparison digests.

## Budgets and failure dispositions

`OptimizerBudget` declares explicit positive ceilings for every dimension: candidates, trials,
bootstrapped/labeled demos, threads, errors, calls, input tokens, output tokens, elapsed
milliseconds, and retained artifacts (≤ 8). `OptimizerConfig` is fully injected — seed, budget,
program/prompt/model identities, model configuration digest, gate, temperature — and never reads
the ambient environment. A `_BudgetMeter` enforces call, token, and elapsed ceilings during
compilation; exhaustion is terminal and never retried automatically.

`compile_programs(...)` returns a `CompilationResult` with one closed `CompilationDisposition`
(`completed`, `no_improvement`, `cancelled`, `provider_failure`, `malformed_output`,
`budget_exhausted`, `optimizer_failure`) and, on failure, a matching `OptimizationErrorCode`.
Cancellation is polled through an injected predicate. Failure results carry no artifact, no permit,
and no exception text: dispositions are value-free, so secrets, absolute paths, and unrestricted
model text cannot leak into a disposition. `evaluate_held_out(...)` returns a
`ComparisonDisposition` (`improved`, `tied`, `regressed`, `insufficient`, `not_comparable`,
`sealed_test_access`) and only claims improvement when the gate is satisfied.

## Provenance artifact

`CompiledProgramArtifact` is the canonical, credential-free record of one bounded compilation. It
binds: artifact version, corpus manifest digest, train and development digests, program identity,
prompt identity, the bounded optimized instruction document, model identity and model configuration
digest, optimizer configuration digest, seed, budget digest, budget usage, baseline-versus-compiled
development score records, the comparison digest, and the disposition. It round-trips byte-stably
through `to_canonical()`/`from_canonical()`, is capped at 64 KiB, rejects unknown members, oversized
instructions, control characters, absolute paths, URLs, and credential markers
(`unsafe_instruction_text`), and never stores raw model responses or DSPy traces.
`HeldOutComparison` binds the same identities plus the test-split digest, so an improvement claim is
only meaningful for the exact manifest, split, program, prompt, model, optimizer, configuration,
budget, and seed it was produced under.

## Local-only, no-cache status

M2 DSPy optimization is local-only. There is no Token Lab or external provider path, no DSPy cache
(`cache=False`), no on-disk optimizer logs (`log_dir=None`), no optimizer statistics tracking, and
no persistence of compiled programs beyond the canonical artifact document produced by the caller.
Nothing in this package writes files; the corpus is read-only.

## Verification

From the locked Python 3.12 environment with `PYTHONPATH=src` and no network access:

Authoritative host verification must use a Python 3.12 environment synchronized to `uv.lock`;
the controller host's unrelated Python 3.14 runtime is outside this project's supported range.
The trusted Workbench verifier profile must therefore include the locked `dspy==3.5.0` and
`langgraph==1.2.24` runtime dependencies; an executable-only verifier fingerprint is insufficient
when its installed package set changes.

```text
python -m pytest tests/optimization -q -p no:cacheprovider
python -m pytest tests -q -p no:cacheprovider
python -m ruff check .
python -m mypy src/adversarial_testing
uv lock --check
git diff --check
```

All optimization tests use injected fake DSPy language models and compiler doubles; none of them
contact a provider. Review `tests/regression/test_model_free_isolation.py` whenever a new runtime
dependency is added: DSPy remains confined to this package and must not enter the M1 model-free
import path.
