# ATS v1.0 Architecture

## Status and scope

This document describes the implemented Adversarial Testing System v1.0
architecture. It supersedes the v0.3 proposed design as the current system
overview while preserving that earlier document as design history.

ATS is an evidence-first software quality-assurance framework. Its first system
under test is the Teleoperation Command Interpolator (TCI). The architecture
separates deterministic execution and mechanical evaluation from optional,
non-authoritative model assistance.

## Authority model

The controlling chain is:

1. a human or model proposes bounded structured work;
2. closed schema and policy validation determine whether the proposal is
   admissible;
3. a retained admission binds a registered target, scenario, property, budget,
   and identity;
4. deterministic orchestration invokes only the admitted capability;
5. a target-specific adapter executes within the reviewed host boundary;
6. a mechanical oracle evaluates retained evidence;
7. a human accepts, rejects, or defers material findings and patches.

Models, LangGraph, DSPy, caches, and development agents cannot bypass this
chain. Missing or malformed evidence is never success.

## Components

| Component | Responsibility | Authority |
| --- | --- | --- |
| Canonical schema layer | Closed records, canonical bytes, digests, and versioned validation | Rejects malformed or unknown data; no execution |
| Campaign kernel | Deterministic scheduling, budgets, event ordering, and terminal dispositions | Runs admitted cases only |
| Evidence and replay | Append-only records, manifests, integrity checks, and deterministic replay | Detects missing or changed evidence |
| Target adapter | Converts one admitted case into target-specific execution | Limited to its registered target and host policy |
| Mechanical oracle | Evaluates explicit properties from retained evidence | Owns mechanical pass/fail, not finding acceptance |
| Model boundary | Typed scenario proposals and finding critiques | Advisory only; tool calls and authority claims are rejected |
| LangGraph workflow | Durable proposal, approval, execution, interruption, and restart state | Coordinates injected capabilities; creates no new authority |
| DSPy evaluation | Bounded comparison of advisory programs on frozen examples | Optimizes proposal usefulness, not oracle truth |
| Human review | Accepts findings, design choices, patches, and publication | Final material decision authority |

## Deterministic path

The model-free path is the architectural baseline. It can validate a campaign,
run the in-process fixture, retain evidence, evaluate mechanical properties, and
replay the result without an API key, model, cache, LangGraph, DSPy, or network
connection.

The public CLI intentionally exposes only the reviewed `run` and `replay`
operations. Resource budgets include cases, steps, virtual elapsed time,
artifact bytes, and failure counts.

## Model-assisted path

Model requests and responses use closed typed contracts. Provider output is
untrusted until it passes decoding, schema, size, and policy checks. A proposal
may identify only registered work; it cannot supply an executable, path,
credential, target mutation, oracle result, finding decision, or patch
acceptance.

LangGraph records intent before capability calls and preserves explicit
interruption states. Ambiguous provider outcomes require reconciliation rather
than silent repetition. DSPy operates on bounded development and held-out
examples and reports multidimensional advisory-quality metrics.

## TCI integration

TCI integration is target-specific rather than a generalized execution layer.
The registered corpus and profile bind:

- target, source, executable, schema, and corpus identities;
- scenario and property identifiers;
- command, tick, telemetry, duration, and stream budgets;
- process isolation, no-shell launch, bounded environment, and cleanup policy;
- request, result, receipt, and evidence digests.

Virtual-time campaigns support deterministic behavioral qualification.
Real-thread campaigns characterize an observed Windows software envelope.
Neither path is a robot or hardware safety certification.

## Evidence and findings

Every admitted execution produces content-addressed records sufficient to
identify the target, inputs, outputs, process disposition, oracle result, and
cleanup state. Replay checks canonical meaning without rerunning the target.

An oracle violation is not automatically a published defect. Review must
consider target, corpus, adapter, oracle, harness, and specification error. The
TCI study demonstrated this distinction by preserving both an initial corpus
mismatch and a later confirmed contract/implementation discrepancy.

## Cache boundary

Vanilla ATS contains no semantic-cache dependency. Cached ATS is a separately
versioned distribution that wraps optional advisory-provider calls only. Cache
state may not alter target execution, mechanical oracles, evidence identity,
campaign state, safety classification, finding acceptance, patch acceptance, or
human decisions.

## Extension boundary

Adding a new system under test requires reviewed schemas, a target profile,
registered scenarios and properties, an adapter, mechanical oracles, budgets,
fixtures, and qualification evidence. Generalized Workbench dispatch,
machine-specific operations, credentials, and private campaign-control state
are not ATS runtime components.

## Assurance limits

ATS can discover and reduce counterexamples, characterize observed behavior,
suggest bounded changes, and retain reproducible evidence. It does not prove
universal correctness, guarantee exhaustive discovery, certify physical
systems, or authorize unreviewed execution or patches.

See the [threat model](security/threat-model.md), [field guide](ATS_FIELD_GUIDE.md),
[Cached ATS architecture](design/CachedATSArchitecture.md),
[semantic-cache whitepaper](whitepapers/ATS_SEMANTIC_CACHE_WHITEPAPER.md), and
[evidence-to-claim crosswalk](EVIDENCE_TO_CLAIM_CROSSWALK.md) for the operational,
research, and claims boundaries.
