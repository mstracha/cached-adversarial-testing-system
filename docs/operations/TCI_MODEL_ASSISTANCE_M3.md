# TCI model assistance: deterministic admission

TASK-016 revision 4 adds the deterministic boundary between advisory model output and a registered
TCI request. It does not add orchestration or execution.

## Authority boundary

A `TCIScenarioSelection` contains exactly a version, proposal digest, registered scenario ID, and
one property ID. It cannot carry a scenario mutation, request document, target or executable
identity, process limit, path, credential, evidence, oracle result, or acceptance decision.
Untrusted bytes or mappings enter through `admit_registered_selection`, which reduces every
decoding or validation failure to the stable `selection_invalid` code.

The host creates `TCIPlanningContext` from:

- the committed v2 catalog bytes and candidate manifest bytes;
- a request template already accepted by `validate_request_bytes`;
- program, prompt, budget, and seed identities.

Admission validates the candidate lineage, resolves one unchanged scenario, verifies that the
selected property is attached to it, replaces only the template's scenario, and validates the
complete request again. It then creates an `AttackCase` and a canonical `TCIAdmissionRecord`
binding the proposal, selection, corpus, manifest, candidate profile, executable, program, prompt,
budget, seed, request, and attack-case identities.

`TCIAdmissionStore` writes that record create-only as `<record-digest>.json`. Existing identical
bytes are idempotent success. Existing conflicting, malformed, noncanonical, symlinked, or
misaddressed content fails closed. A successful decision is returned only after read-back and
digest verification.

## Rejections

Failures cross the boundary only as `AdmissionRejectionCode` values. Exception text, filesystem
paths, rejected input values, and validation details are not exposed in a decision.

## Durable campaign consumption

TASK-017 adds `AdmittedTCICampaignNode`, a narrow adapter for the existing durable
`OrchestrationGraph`. The graph writes the campaign-running checkpoint before calling the adapter,
owns cancellation and campaign budgets, and turns an ambiguous restart into an explicit
`interrupted` state without repeating the call. The proposal output digest is the admission-record
digest; there is no second identity that can drift from the human-approved value.

The adapter loads exactly that retained record, uses its unchanged `AttackCase`, and calls one
injected campaign capability. Missing, malformed, noncanonical, tampered, misaddressed, symlinked,
or oversized records fail before the capability is invoked. The adapter accepts no target,
executable, build, path, evidence, oracle, credential, cache, finding, or acceptance input.

## Advisory evaluation

`evaluate_admission_trials` consumes only bounded closed trial records and a host-owned registered
scenario/property universe. It reports exact integer ratios for admission yield, registered-property
coverage, invalid-selection burden, duplicate burden, and human-review burden. Its canonical report
binds the sorted trial and registered-property identities. It cannot inspect model text, provider
traces, execution output, oracle truth, evidence, findings, credentials, or held-out labels.

Admission and evaluation still do not execute TCI. The production-host canary is a separate,
coordinator-run acceptance activity described in `M3A_ACCEPTANCE.md`.
