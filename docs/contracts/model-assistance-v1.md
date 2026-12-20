# ATS Model Assistance Contract v1

## Scope

M2 adds bounded model proposal and critique without changing ATS Core authority. The deterministic
campaign kernel, schema validator, evidence store, replay reader, and mechanical oracle remain
usable with every model, graph, optimizer, cache, and network provider disabled.

## Authority

The only permitted authority flow is:

1. a model proposes a scenario or critiques an explanation;
2. closed typed validation admits or rejects that output;
3. the deterministic runner alone selects and executes admitted work;
4. a mechanical oracle alone classifies retained execution evidence;
5. a human accepts, rejects, or defers a material finding.

Model text, retrieved content, source comments, prompts, graph state, and cache entries are untrusted
data. They cannot authorize tools, select an executor, mutate ATS Core state, classify safety, turn
missing evidence into success, or accept a finding.

## Typed records

### Scenario proposal

A proposal contains a version, proposal ID, bounded hypothesis, property references, a closed
candidate attack-case value, assumptions challenged, expected information gain in the closed range
zero through one, and provenance. Validation does not imply execution eligibility; ATS Core must
independently validate the candidate case and campaign budgets.

### Finding critique

A critique contains a version, critique ID, finding/evidence references, one of `confirmed`,
`rejected`, or `ambiguous`, bounded rationale, bounded missing-evidence references, and provenance.
It is advisory and cannot alter the finding lifecycle.

### Invocation record

Every call records provider profile, model identity, model configuration digest, prompt or program
version, input digest, output schema, seed where supported, security scope, requested cache policy,
token/latency accounting, terminal status, output digest when present, and error code when absent.
Raw credentials, unrestricted prompts, absolute local paths, and unbounded provider errors are never
retained.

## Budgets and failure semantics

Each model-assisted campaign has positive finite ceilings for calls, input tokens, output tokens,
elapsed milliseconds, proposals admitted, and human-review items. Exhaustion, cancellation,
provider failure, malformed output, schema rejection, interruption, and restart are distinct
terminal or resumable states. None is success and none is retried without consuming an explicit
attempt budget.

## Durability and idempotency

Graph state is versioned and checkpointed after each bounded node. Node identities derive from the
canonical input, contract version, program version, and security scope. Resuming the same completed
node returns its retained output rather than issuing another model call or campaign execution.
Cancellation is durable. A restart cannot erase budget use, approvals, evidence, or terminal state.

## Privacy

- `local-only`: source, evidence, prompts, and outputs remain on approved local/private endpoints.
- `public-sanitized`: only pinned public source and explicitly scrubbed synthetic records may leave
  the local trust zone.
- `prohibited-external`: secrets, private source, unrestricted evidence, local paths, credentials,
  personal data, and mutable live-target state never enter an external model request.

M2 v1 uses local-only Strata and LFM endpoints. Token Lab is excluded.

## Evaluation gate

The handwritten model-assisted baseline is compared with model-free and seeded-random proposal
baselines on a frozen train/development/test corpus. DSPy may optimize only against train and
development data. M2 succeeds only if held-out seeded-defect discovery or useful-proposal yield
improves without increasing false findings, authority violations, irreproducibility, unbounded cost,
or human-review burden beyond the declared budget.

## Cache boundary

M2 uses no semantic cache. A later separate study may cache only optional model invocations and must
compare no cache, exact cache, and gated semantic cache on identical pinned workloads. Execution,
oracles, evidence, state transitions, safety classifications, finding acceptance, and human decisions
are never cached.
