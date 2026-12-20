# ATS M1 Threat Model

## Protected properties

M1 protects deterministic campaign meaning, immutable evidence, bounded resource use, repository
scope, credential secrecy, and the rule that missing or malformed evidence never becomes success.

## Trust boundaries

- Campaigns, attack cases, fixtures, adapter output, and retained artifacts are untrusted input.
- The ATS kernel and mechanical oracle implementations are trusted only after versioned review and
  verification.
- Agent-generated code is untrusted until collection, tests, and human review pass.
- Agent Workbench controls development worktrees; it is not an ATS runtime dependency.
- Strata and LFM may implement code but have no authority to alter task scope or accept results.

## Principal threats and controls

| Threat | Required control |
|---|---|
| Schema confusion or unknown fields | Closed versioned schemas and rejection before execution |
| Path traversal or symlink escape | Relative normalized paths, root containment, no symlink following |
| Resource exhaustion | Case, step, time, artifact-byte, and concurrency ceilings |
| Nondeterministic ordering | Seeded scheduling and monotonic semantic event sequence |
| Missing evidence reported as pass | Explicit `insufficient_evidence` and `oracle_error` outcomes |
| Evidence replacement or tampering | Atomic finalization, SHA-256 manifests, no overwrite, replay verification |
| Secret or host-data leakage | Redaction rules; no credentials, environment, or absolute paths in evidence |
| Unsafe target execution | Fake adapters only in M1; no shell, network, TCI executable, or hardware |
| Agent scope expansion | Closed task paths, frozen inputs, one attempt, collection and review gates |
| Duplicate work after network loss | Stop and reconcile exact retained state; never automatic retry or deletion |
| Model influence over verdicts | No runtime models in M1; mechanical oracles own outcomes |

## Operational inference constraint

The LFM endpoint is private-network inference used by an implementation agent, not by ATS runtime.
Its host's internal CPU/GPU cooling remains operational; an external auxiliary cooling pad is out
of service. LFM work remains capacity one with no concurrent local inference workload. Before a
later dispatch, check ordinary endpoint reachability and use existing temperature telemetry only if
available without installation or privilege. No numeric thermal threshold is invented here.

Loss of endpoint reachability is a stop requiring lifecycle reconciliation. It does not prove task
failure and does not authorize retry, state deletion, lease replacement, or another owner.

## M1 stop conditions

Stop before integration on validation or verification failure, frozen-input drift, unexpected or
unsafe path, nondeterministic replay, evidence conflict, external-operation attempt, endpoint loss,
lease uncertainty, dependency mismatch, or any need to broaden the approved task.
