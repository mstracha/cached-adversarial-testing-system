# ATS Implementation Checkpoint

**Date:** December 5, 2026
**Status:** M3a implemented, accepted, integrated, and production-canary verified for local v0.3.0

## What exists

- The complete deterministic M1 kernel: closed schemas, bounded campaigns, mechanical oracles, append-only evidence, replay, CLI, and independent regressions.
- Typed, non-authoritative proposal and critique contracts with a local-provider baseline.
- Durable LangGraph checkpoints for proposal, approval, campaign execution, cancellation, budget exhaustion, interruption, and restart.
- A bounded DSPy 3.5 optimization boundary with train/development/test separation and deterministic measurement records.
- A pinned TCI virtual-time request/result contract, registered candidate corpus, mechanical expectations, and deterministic admission records.
- A constrained Windows production host using zero-capability AppContainer identity, Job Object limits, bounded pipes, executable hashing, and verified cleanup.
- A durable admitted-TCI campaign node that passes only the unchanged retained `AttackCase` to an injected execution capability.

## Demonstrated progression

1. Native characterization of pinned TCI v1.0.0 produced deterministic evidence and isolated an inclusive minimum-message-interval contract discrepancy.
2. The TCI candidate and ATS corpus were corrected without rewriting the original evidence.
3. The candidate corpus passed 33 isolated production launches across 11 scenarios, with no retries, stderr output, harness errors, residual processes, residual profiles, or nonempty sandboxes.
4. The M3a retained canary passed one candidate-profile request through registered admission, LangGraph approval and campaign checkpoints, the production host, deterministic replay, and verified cleanup.

## Current authority chain

```text
optional model selection
    -> typed validation
    -> registered scenario/property admission
    -> immutable admission record and AttackCase
    -> durable human-approval checkpoint
    -> constrained production-host execution
    -> schema and mechanical validation
    -> retained evidence and deterministic replay
    -> human finding acceptance
```

Models, DSPy, caches, and orchestration never determine oracle truth, safety classification, or finding acceptance.

## Current verification

- Canonical integration commit: `c5ecec05bc862201d3ccffe82a299d054b28ab1c`
- Full suite: 1,714 passed; 17 expected Windows symlink-privilege skips.
- Ruff: clean.
- Strict mypy: clean for the new M3a source boundary.
- Retained canary evidence manifest SHA-256: `ae1233ea2e5648273b247a9edde127a7e43e8e102bf242fb74671dd19262683e`.
- Canonical main: clean after integration and canary verification.

## Next implementation target

M3b freezes one comparative workload and measures handwritten versus DSPy-optimized selection under identical model, seed, budget, scenario, and property identities. It measures admission yield, registered-property coverage, invalid and duplicate burden, review burden, tokens, and latency. Only admitted finalists may reach TCI. Broader virtual-time exploration follows only after the comparison is reproducible.

M4 remains a separate cache study comparing no cache, exact cache, and gated semantic cache on the frozen workload. Execution, oracles, evidence, state transitions, findings, and human decisions are never cacheable.

## Claim boundary

This checkpoint establishes a local software-only virtual-time path through optional advisory selection, deterministic admission, durable orchestration, isolated TCI execution, and replay. It does not establish broad adversarial coverage, general model improvement, cache value, real-time behavior, thread behavior, ROS2, robot, hardware, publication, certification, or universal correctness.
