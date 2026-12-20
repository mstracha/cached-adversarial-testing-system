# M2 Acceptance Guide

## Purpose

This is the operator gate for the model-assisted M2 foundation. M2 adds typed
advisory model contracts, deterministic fake-provider behavior, durable LangGraph
orchestration, a local provider bridge, a frozen evaluation corpus, conservative
DSPy optimization, and independent cross-component regressions.

The frozen M2 product baseline is
338c5f9707be243417972fa3e2d38d13e92a537a. TASK-012 collection and
verification manifests are immutable external evidence under
local/dispatch/TASK-012-r1; their hashes are recorded in the accepted attempt
and review records to avoid a self-referential digest inside this collected
file.

Models remain advisory. A validator admits output, a human authorizes campaign
execution, the deterministic runner executes, and mechanical oracles classify
retained evidence. The model-free M1 path remains available without a provider,
LangGraph invocation, or DSPy optimization.

## Verification

Run from the repository root in the locked Python 3.12 environment:

    $env:PYTHONPATH = (Resolve-Path src).Path
    python -m pytest tests/regression/test_m2_determinism.py tests/regression/test_m2_authority.py tests/regression/test_m2_failures.py -q -p no:cacheprovider
    python -m pytest tests -q -p no:cacheprovider
    ruff check tests/regression/test_m2_determinism.py tests/regression/test_m2_authority.py tests/regression/test_m2_failures.py
    mypy --strict src/adversarial_testing
    uv lock --check
    git diff --check

If the package is installed by the locked environment, the explicit PYTHONPATH
assignment is unnecessary. The Workbench verifier supplies the source-layout
path deterministically.

## Component Map

| Boundary | M2 role | Authority |
|---|---|---|
| model.contracts | Closed proposals, critiques, requests, and invocation receipts | Advisory data only |
| model.fake_provider | Deterministic offline provider for tests | No external capability |
| model.local_provider | Explicit local inference transport | Produces advisory output only |
| orchestration | Durable LangGraph proposal, review, restart, and campaign sequencing | Requires human approval before campaign execution |
| evaluation | Frozen train/development/test corpus and exact scoring | Labels evaluation data; does not classify live findings |
| optimization | Bounded DSPy compilation and held-out comparison | May issue only a bound evaluation permit or improvement assessment |
| campaign | Deterministic bounded execution kernel | Executes admitted cases |
| evidence | Append-only retention and replay | Preserves mechanical evidence |

## Evidence Identities

Acceptance evidence binds:

- canonical request, proposal, invocation, checkpoint, score, optimizer, and
  artifact digests;
- corpus manifest and split digests;
- model, model-configuration, program, prompt, seed, and budget identities;
- durable orchestration counters and terminal dispositions;
- campaign semantic digest, replay identity, and evidence-root digest.

Identical canonical input and seeds must reproduce the same identities. Identity
changes must make comparisons non-comparable rather than silently transferable.
Restart must not repeat a completed or ambiguous capability invocation.

## Windows Symlink Conditions

The full suite may skip only tests whose setup cannot create a required symlink
under the current Windows account or filesystem. Pytest must report each skip
with its explicit platform or permission reason. A skipped symlink test is not
evidence that traversal protection passed on that host; Linux CI or a
symlink-capable Windows environment must retain coverage.

The three TASK-012 M2 regression modules do not require symlink privileges and
must not be skipped. The accepted Windows run contains 14 explicit
symlink-permission skips in the pre-existing suite and no TASK-012 skips.

## Established Claims

Passing this gate establishes, for the committed synthetic and offline fixtures:

1. Advisory request and provider identities are deterministic and seed-bound.
2. LangGraph checkpoints preserve terminal state, cancellation, budget use, and
   at-most-once behavior across restart.
3. Campaign execution requires an explicit human approval transition.
4. Provider failure, malformed output, cancellation, budget exhaustion, and
   interruption remain distinct bounded dispositions.
5. Raw provider exception text is not retained as semantic error evidence.
6. Optimizer ties, regressions, identity mismatches, and increased review burden
   cannot become improvement claims.
7. The optimizer objective contains advisory metrics, not oracle classification,
   finding acceptance, executor selection, credentials, or tool authority.
8. The model-free campaign and replay path remains deterministic with model
   assistance disabled.

The accepted evidence must report 80 TASK-012 focused tests and 1,149 full-suite
tests after this correction, subject only to the 14 Windows symlink skips above.

## Non-Claims

This gate does not claim formal proof, certification, universal safety, live
provider quality, TCI defect discovery, semantic-cache value, production network
reliability, signed attestation, ROS2 or hardware validation, or permission for a
model to execute cases or accept findings. It does not show that DSPy improves a
live model; it shows that optimization and comparison are bounded and
conservative under the frozen synthetic corpus.

## Residual Risks

- Fake and loopback providers do not reproduce all live-provider latency,
  streaming, throttling, or nondeterminism.
- Durable local hashes detect mutation but are not remote signatures.
- Corpus quality and seeded mechanisms limit what optimization scores mean.
- Platform filesystem behavior still requires cross-platform CI.
- Every real target and cloud disclosure needs a separate adapter contract,
  privacy decision, budget, and campaign authorization.

## M3 Entry Gate

M3 TCI process-boundary work may begin only after:

1. the focused TASK-012 pack and full suite pass;
2. Ruff, strict mypy, lock verification, and diff hygiene pass;
3. immutable Workbench collection and verification evidence binds these four
   outputs;
4. independent semantic review accepts the evidence;
5. the TCI commit, license, executable hash, compiler and platform configuration,
   input protocol, structured result schema, artifact policy, and process budget
   are frozen;
6. simulation and virtual-time testing is separated from any later live hardware
   authorization.

M3 should begin with a disposable local TCI process, structured JSON input and
output, mechanical oracles, and retained evidence. Live hardware remains out of
scope.
