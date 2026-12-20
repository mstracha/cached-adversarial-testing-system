# M3a acceptance

TASK-017 closes the model-to-TCI authority boundary. It does not expand the authority of a model,
the evaluator, or the implementation agent.

## Implementation acceptance

The implementation is acceptable only when:

1. The generic LangGraph checkpoint contains the approved admission-record digest and records
   `campaign_running` before the injected campaign capability is called.
2. The campaign adapter loads exactly that digest, derives the retained `AttackCase` unchanged,
   and exposes no target, executable, build, process-limit, path, evidence, oracle, credential,
   cache, finding, or acceptance parameter.
3. Missing, tampered, noncanonical, misaddressed, identity-mismatched, symlinked, and oversized
   admission records fail before campaign invocation with bounded value-free codes.
4. Cancellation, exhausted budgets, completed replay, and ambiguous restart never repeat a
   campaign call.
5. Advisory metrics are exact integer numerator/denominator records over bounded closed inputs.
   They do not inspect execution output, oracle truth, accepted findings, unrestricted model text,
   provider traces, credentials, or held-out labels.
6. Focused tests, the independent regression, the full suite, Ruff, strict mypy, lock validation,
   frozen-path checks, and diff hygiene pass.

## Post-integration retained canary

After integration, the coordinator may run one candidate-profile production-host canary. It must
use the pinned catalog, manifest, request schema, candidate profile, executable digest, program,
prompt, budget, seed, and admitted record identities.

The retained evidence set must bind:

- canonical selection and request bytes and digests;
- the immutable admission record and unchanged attack-case digest;
- the pre-call checkpoint and campaign node identity;
- the campaign result and deterministic replay digests;
- host, executable, build, and process-limit identities;
- the cleanup receipt.

The canary has no retry. Acceptance requires exit code zero, empty stderr, a schema-valid result,
identical replay semantics, zero residual processes, zero residual AppContainer profiles, and zero
nonempty sandboxes. Any ambiguity, retry, identity mismatch, incomplete evidence, or cleanup failure
is a failed canary rather than a partial success.

## Claim boundary

A passing canary demonstrates one retained candidate-profile execution through the admitted-record
and production-host boundaries. It is not a model-quality claim, not an adversarial-coverage claim,
not an accepted-finding claim, not a real-time claim, not a thread-scheduling claim, not a ROS2
claim, not a robot claim, not a hardware claim, and not a publication or certification claim.

Comparative DSPy quality evaluation, broader adversarial campaigns, real-time/thread behavior,
ROS2, robots, hardware, caching, publication, and finding acceptance remain separate successor work.
