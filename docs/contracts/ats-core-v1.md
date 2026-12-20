# ATS Core v1 Semantic Contract

**Status:** Frozen baseline for the model-free M1 implementation campaign  
**Authority:** This contract defines reusable ATS kernel semantics. Existing design sources and
root-level schemas remain authoritative historical inputs and are not rewritten by this contract.

## Boundary

ATS Core is a deterministic, domain-neutral pipeline for validating a campaign, executing bounded
cases against an explicitly supplied target adapter, applying mechanical oracles, retaining
content-addressed evidence, and producing replayable results.

The existing root-level schemas are preserved as the reviewed design baseline:

- `schemas/scenario.schema.json` is explicitly a Teleoperation Command Interpolator scenario
  profile. It is domain data, not the generic core attack-case contract.
- `schemas/property-catalog.schema.json` and `catalogs/property-catalog.v0.1.json` contain the first
  TCI property profile. Property identifiers and predicates remain domain-owned.
- `schemas/campaign-manifest.schema.json` and `schemas/finding.schema.json` are design-era contracts
  whose model and TCI assumptions must be represented through adapters or versioned migration,
  never silently reinterpreted.

M1 may add generic schemas under `schemas/core/`. It must not delete or modify the four preserved
root schemas.

## Core records

The generic contract separates six closed, versioned records:

1. **Campaign**: campaign identity, target profile reference, case references, deterministic seed,
   budgets, and stop policy.
2. **Target**: adapter kind, immutable configuration digest, and declared capabilities. The record
   contains no credential value and grants no execution authority by itself.
3. **Attack case**: domain profile reference, canonical payload, seed and provenance. Core treats
   the payload as untrusted data.
4. **Oracle result**: oracle identifier and version, case and evidence digests, one closed outcome,
   and a bounded explanation. The outcomes are `pass`, `violation`, `not_applicable`,
   `insufficient_evidence`, and `oracle_error`.
5. **Event**: monotonically ordered state transition with campaign, case, sequence, event kind,
   and deterministic payload. Wall-clock display data cannot determine ordering.
6. **Campaign result**: terminal disposition, counts, evidence root digest, replay identity, budget
   use, and explicit stop reason.

Unknown members are rejected. Every schema has `additionalProperties: false` at authoritative
object boundaries. Canonical JSON is UTF-8, uses sorted keys and deterministic separators, and
forbids non-finite JSON numbers. Content identity is lowercase SHA-256 of canonical bytes.

## Deterministic state machine

The model-free campaign states are:

`created -> validated -> running -> stopping -> completed`

Terminal alternatives are `rejected`, `cancelled`, `budget_exhausted`, and
`infrastructure_failed`. A target or oracle exception is data that drives an explicit terminal or
case outcome; it is never interpreted as success. Missing evidence cannot become `pass`.

For identical validated inputs, adapter versions, seeds, and budgets, the ordered event stream and
campaign-result semantic digest must be identical. Host paths, process identifiers, and wall-clock
timestamps are excluded from semantic identity.

## Budgets and stopping

The kernel enforces positive finite ceilings for cases, steps, elapsed execution, and retained
artifact bytes. Zero model calls are permitted and required for M1. Budget exhaustion is an
ordinary, explicit result. No hidden retry is allowed.

M1 stops on validation failure, target or oracle infrastructure failure that makes evidence
unreliable, cancellation, a declared budget, unsafe artifact path, digest conflict, or operator
request. Restart and replay may reuse verified immutable artifacts but may not overwrite them.

## Adapter boundary

The kernel owns state transitions, budgets, event ordering, evidence references, and result
semantics. Target and oracle adapters are injected capabilities with typed inputs and outputs.
Adapters cannot mutate campaign definitions, change budgets, classify their own missing evidence
as success, or write outside their assigned artifact namespace.

M1 provides only fake in-memory or fixture-backed target and mechanical-oracle adapters. It does
not execute TCI, access a network target, invoke a model, or control hardware.

## Evidence and replay

Evidence is finalized atomically into a content-addressed local namespace. A manifest records every
relative path, byte count, media type, and digest. Absolute paths, credentials, authorization
headers, environment values, and model reasoning are forbidden. Replay verifies manifests and
recomputes semantic output; it never repairs or replaces conflicting evidence.

## Excluded from M1

LangGraph, DSPy, model clients, semantic caches, TCI executables, external providers, live network
targets, robots, teleoperation hardware, mutable external systems, and publication are outside the
M1 authority boundary.

## Human gates

Changing this contract, weakening an oracle, broadening a target, accepting residual risk, or
integrating an implementation requires human review. Passing tests do not authorize integration.
