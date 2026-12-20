# Model-Free M1 Acceptance

## Scope

M1 is a deterministic, local vertical slice of ATS Core. It exercises the
integrated campaign kernel, fake target, mechanical oracle, schema validation,
evidence store, replay reader, and command-line interface. It makes no model,
provider, network, TCI runtime, cache, robot, or hardware claim.

## Acceptance Guarantees

The accepted implementation must demonstrate all of the following with the
committed model-free fixture and independent regression pack:

- campaign selection and scheduling are stable under input permutation;
- case, step, elapsed-time, artifact-byte, and failure budgets terminate with
  explicit bounded reasons;
- canonical JSON bytes, content digests, persisted records, and replay state
  are deterministic for identical inputs;
- evidence mutation, truncation, reordering, digest rewriting, and orphaned or
  unsafe paths fail closed;
- evidence roots and owned paths cannot escape through traversal or symlinks;
- missing or mismatched evidence cannot become a passing oracle conclusion;
- the M1 source tree has no model, graph, DSPy, semantic-cache, HTTP, socket,
  subprocess, TCI runtime, or hardware integration dependency.

These guarantees cover only the fake target and mechanical oracle operating on
local fixture data. They do not establish quality, safety, or compatibility for
any live model, provider, network service, TCI command stream, robot, or other
mutable external system.

## Verification Commands

Run from the repository root in the locked Python environment:

```powershell
$env:PYTHONPATH = (Resolve-Path "src").Path
python -m pytest tests/regression -q -p no:cacheprovider
python -m pytest tests -q -p no:cacheprovider
ruff check tests/regression
mypy --strict src/adversarial_testing
git diff --check
```

The Workbench authoritative verifier runs the two pytest profiles from the
versioned task record. A green local command is supporting evidence, not a
substitute for the retained collection and verification records.

## Evidence Locations

For TASK-006, review these immutable Workbench artifacts after collection:

- `local/collections/TASK-006-r2/`
- `local/verification/TASK-006-r2/`
- `local/attempts/TASK-006-r2/`
- `local/reviews/TASK-006-r2/`

The collection must contain exactly the five files under `tests/regression/`
and this guide. It must report no source, schema, contract, dependency, or
configuration change.

## Residual Risks

- SHA-256 evidence chains detect local mutation but are not a signed or remote
  attestation mechanism.
- Filesystem behavior can vary across platforms; symlink tests may be skipped
  only when the host cannot create the required fixture.
- Deterministic fake adapters do not model latency, concurrency, partial
  delivery, provider errors, or nondeterministic model output.
- Static import isolation cannot prove that future external integrations are
  secure; each later integration requires its own contract and adversarial
  campaign.

## Human Gate

M1 may be accepted only after an independent reviewer confirms the focused and
full suites pass, the collection is scope-clean, the acceptance claims remain
bounded to model-free behavior, and all retained evidence is internally
consistent. Integration, publication, live-system execution, and progression
to model-backed stages remain explicit human decisions.
