# Paired Live Execution

TASK-006 implements the bounded execution and evidence layer for the sealed M4 paired
live study. The package remains an injected orchestration layer: it does not construct a
provider, embedding backend, endpoint, credential, cache service, ATS target, or TCI
target. `tools/run_paired_live_study.py` is the only host composition root and is inert
until explicitly invoked.

## Frozen run

The engine consumes the TASK-005 plan without changing corpus membership, workload
order, seeds, or policy. It executes nine distinct arm/repetition slots. Each slot has
one excluded warm-up followed by the fixed 31-record held-out workload, for exactly 279
measured trials when the run completes. Every slot receives a fresh store identity.

The runtime freeze binds the approved local Strata model, generation limits, FastEmbed
BGE implementation and preprocessing, output schema, and pinned semantic-cache adapter.
The committed runtime configuration contains no endpoint, credential, or host path.
The host driver accepts only a loopback provider endpoint and obtains its credential
from the external `ATS_PAIRED_LIVE_CREDENTIAL` channel.

## Arm behavior

- No-cache always invokes the injected provider.
- Exact-cache reuses only byte-identical responses that pass closed-schema validation.
- Gated semantic reuse passes through the pinned adapter and deterministic checks;
  uncertainty, a miss, or a veto falls back to the same local provider.
- `never` policy bypasses lookup and admission in every arm.

Warm-up traffic is retained separately and cannot enter a measured store. Retries are
disabled. The engine records typed trial references and mechanical score propagation,
but it does not compute aggregate metrics, run ablations, or make a promotion decision.
Those responsibilities belong to TASK-007.

## Evidence and failure

Evidence uses the closed Draft 2020-12 schema in
`schemas/paired-live-evidence.schema.json`. Preflight, warm-up receipts, trial
references, store summaries, and partial or final manifests are canonical and
hash-linked. A complete manifest binds the plan, corpus, runtime, upstream identity,
nine warm-ups, 279 unique trial digests, nine store summaries, budget disposition, and
root digest. Retained records exclude raw model text, provider bodies, exception text,
credentials, endpoints, and private paths.

The first warm-up, provider, timeout, cancellation, identity, schema, cache, store,
evidence, or wall-clock failure ends the campaign. Prior successful evidence remains
retained and the terminal manifest is incomplete with a fixed diagnostic code. The
engine does not retry, continue after failure, fabricate a trial, or hash an error as a
semantic output.

## Verification

Implementation verification is offline and uses injected deterministic fakes:

```text
python -m pytest tests/test_live_execution.py tests/regression/test_live_execution_authority.py -q -p no:cacheprovider
python -m pytest tests -q -p no:cacheprovider
ruff check src/ats_cache_study/live_execution.py tools/run_paired_live_study.py tests/test_live_execution.py tests/regression/test_live_execution_authority.py tests/regression/test_authority_boundary.py
mypy --strict src/ats_cache_study/live_execution.py tools/run_paired_live_study.py
git diff --check
```

These checks do not run the live campaign. A live study requires a separately approved,
explicit host invocation after runtime identity verification.
