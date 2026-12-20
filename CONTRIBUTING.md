# Contributing

ATS is being developed through small, reviewable phases. Each phase must preserve the deterministic, evidence-first boundary described in the design specification.

## Development sequence

1. Freeze or explicitly version affected schemas and properties.
2. Add tests and fixtures for the proposed behavior.
3. Implement the smallest coherent change.
4. Run deterministic tests without a model or network dependency.
5. Review generated evidence and documentation.
6. Commit the phase only after the review gate is accepted.

Model output must be treated as untrusted structured input. It must be bounded, schema-validated, and independently checked before it can influence an experiment plan or report. Models must not determine mechanical pass/fail results, safety classifications, state transitions, or finding acceptance.

## Changes to contracts

Changes to schemas, property definitions, oracle semantics, graph transitions, report metrics, or safety boundaries require:

- a version change;
- positive and negative fixtures;
- an explanation of compatibility and historical interpretation;
- regenerated documentation when relevant.

## Pull requests

Keep pull requests narrow enough to review as a single claim. Include the commands used to verify the change, identify generated files, and call out any remaining uncertainty or platform-specific limitation.
