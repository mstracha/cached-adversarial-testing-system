# Teleoperation Command Interpolator Relationship

## Pinned reference

- Public repository: `https://github.com/mstracha/teleoperation-command-interpolator`
- Release: `v1.0.0`
- Commit: `bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87`
- License and public documentation remain owned by that repository.

ATS preserves TCI as its first planned system under test, not as part of the reusable core. The
existing `schemas/scenario.schema.json`, property catalog, scenario example, and TCI-specific design
sections remain unchanged design artifacts.

## Generic versus domain-owned data

ATS Core owns campaign lifecycle, bounded scheduling, evidence manifests, event ordering, generic
target and oracle interfaces, replay, and result semantics.

The TCI profile owns six-joint command shape, sender and delivery time domains, controller periods,
interpolator configuration, joint limits, TCI states and fault reasons, property predicates, and any
future executable adapter.

## M1 restriction

M1 uses fake targets and mechanical fixture oracles only. It does not clone, build, execute, contact,
or modify TCI. No assertion produced by M1 is evidence about the TCI implementation.

A later separately approved task must define the adapter protocol, executable identity, sandbox,
timeouts, artifact contract, and user-present safety boundary before TCI command-stream testing.
