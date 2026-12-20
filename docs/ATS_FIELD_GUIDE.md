# ATS Field Guide

## Purpose

The Adversarial Testing System discovers, reproduces, reduces, and reports software failures while preserving enough evidence to replay and independently review each claim. TCI is the first system under test, but ATS Core is intentionally domain-neutral.

## Authority chain

1. A model may propose a scenario or criticize an explanation.
2. Typed validation decides whether the proposal is admissible.
3. The deterministic runner executes only admitted work within explicit budgets.
4. A mechanical oracle classifies the retained evidence.
5. A human accepts, rejects, or defers a material finding.

No model, cache, development agent, or orchestration framework may bypass this chain.

## What the ATS foundation does

- validates six closed ATS Core record types;
- canonicalizes JSON and binds records to deterministic SHA-256 identities;
- selects and schedules cases deterministically under case, step, time, byte, and failure budgets;
- executes a local fake target and mechanical oracle;
- retains append-only evidence and reconstructs it through replay;
- fails closed on tested mutation, truncation, reordering, digest rewriting, orphaning, and unsafe paths;
- exposes only validated model-free `run` and `replay` commands.
- validates typed, bounded model proposals and critiques without granting them execution or oracle authority;
- checkpoints proposal, approval, campaign, interruption, and restart state through LangGraph;
- supports bounded DSPy compilation and held-out comparison behind an injected local-model boundary;
- admits only registered TCI candidate scenarios and properties into immutable request records;
- executes the pinned TCI virtual-time bridge through a constrained Windows process host;
- retains host identity, executable, request, result, replay, and cleanup evidence.

The accepted M3a canary made one production-host launch with no retry and completed with empty stderr, identical replay, and zero residual processes, AppContainer profiles, or nonempty sandboxes. ATS does not yet claim broad model-quality improvement, semantic-cache value, real-time or thread-scheduling coverage, ROS2, robot or hardware validation, or certification.

## One campaign

The committed fixture at `examples/model-free/campaign.json` contains four deterministic cases. A normal run validates the whole document before execution, produces a terminal campaign result, writes thirteen retained records, and prints a semantic digest. Replay reads those records without executing the target and must reproduce the same disposition and digest.

## Evidence vocabulary

- **Campaign:** immutable selection, seed, target, and budgets.
- **Attack case:** one canonical input with provenance.
- **Event:** monotonically ordered campaign fact.
- **Oracle result:** mechanical outcome bound to retained evidence.
- **Campaign result:** terminal disposition, counts, budget use, evidence root, and replay identity.
- **Finding:** a later human-reviewed claim built from a reproducible violation, not merely a model suggestion.

## Roadmap

- **M1-R / v0.1.0:** release hygiene and the model-free golden demonstration.
- **M2 / v0.2.0 capability set:** typed model proposal and critique, LangGraph durability, evaluation corpus, and bounded DSPy optimization. Integrated into the current release.
- **M3a / v0.3.0:** pinned TCI virtual-time contracts, registered admission, Windows isolation, production qualification, and one retained admitted-orchestration canary. Complete.
- **M3b:** compare handwritten and DSPy-optimized selection on a frozen workload, then broaden deterministic virtual-time campaigns.
- **Later M3:** real-thread, sanitizer, mutation, ROS2, and hardware work only through separate evidence and authorization gates.
- **M4:** separate no-cache, exact-cache, and gated-semantic-cache comparison.
- **Generality:** a second materially different system under test before ATS is treated as reusable assurance infrastructure.

## Relationship to the Workbench and Thinktank

Agent Workbench develops and reviews ATS through bounded tasks. ATS is the runtime assurance engine. Thinktank may later connect ATS evidence to requirements, architecture, change impact, and cross-project reasoning. Repeated real workflows should determine which ALM contracts become permanent; ATS does not begin as a monolithic ALM platform.

## Safe interpretation

ATS can provide strong reproducible evidence that a declared property was violated under a pinned configuration. It cannot prove arbitrary software correct, certify a robot, replace system-specific hazard analysis, or turn missing evidence into success.
