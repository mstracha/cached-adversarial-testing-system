# M3b comparison boundary: frozen experiment contract

TASK-021 revision 1 freezes the deterministic contract for the later handwritten-versus-DSPy
measurement. It adds one committed workload and one pure comparison module. It does not run a
model, compile a DSPy program, execute TCI, or accept anything. Live inference and TCI execution
remain separate coordinator-run activities described in `M3A_ACCEPTANCE.md`.

## Authority boundary

`adversarial_testing.tci.comparison` receives already-typed trial observations and returns one
canonical report. `handwritten` and `dspy` are arm labels only: neither carries execution, model,
target, or acceptance authority. The module imports only the pure canonical-model helpers
(`adversarial_testing.campaign.models`) and the frozen advisory metrics
(`adversarial_testing.tci.evaluation`). It cannot inspect unrestricted model text, provider
traces, execution output, oracle truth, accepted findings, held-out labels, credentials, host
state, or cache state, and it cannot invoke a provider, DSPy compiler, TCI adapter, campaign,
executor, or evidence sink. `tests/regression/test_m3b_comparison.py` proves that boundary
statically and behaviorally.

An `ArmTrial` binds exactly the workload digest and item identifier, the arm label, the model
identity and configuration digest, the program version and digest, the prompt digest, the seed,
the budget digest, one `EvaluationTrial` (selection digest plus the closed admission outcome), and
exact nonnegative `calls`, `input_tokens`, `output_tokens`, and `elapsed_ms` counts. It cannot
carry model text, a request document, a scenario mutation, a path, an executable, a target
authority, a finding, or an oracle result.

## Frozen workload

`catalogs/tci/m3b-comparison-workload.v1.json` holds eight ordered objective records. Each record
has a stable `item_id`, bounded plain `objective_text`, and a fixed `seed`. The document is closed
to exactly `items`, `version`, and `workload_id`. No record carries an expected selection, score,
label, oracle result, finding, credential, local path, executable identity, request document,
scenario mutation, or target authority; the objective text is additionally rejected when it
contains any token in `FORBIDDEN_OBJECTIVE_TOKENS`, so the workload cannot leak an expected arm
output into a later live run.

`parse_workload_bytes` is the only loader. It takes bytes, never a path, so parsing is independent
of the current working directory and locale. It rejects oversized input, excessive depth,
over-long strings, oversized integers, duplicate JSON members, non-finite constants, unknown or
missing members, malformed identifiers, forbidden objective text, invalid seeds, duplicate item
identifiers, and item counts outside `1..MAX_WORKLOAD_ITEMS`. Workload order and digest are
identity: reordering the items produces a different digest, and every trial must carry that exact
digest.

## Pairing

`compare_arms(workload, registered_properties, trials, gate=None)` accepts exactly two complete
arms. Every workload item must be covered by exactly one `handwritten` and one `dspy` trial, and
each pair must agree on the shared experiment identities: model identity, model configuration
digest, seed, and budget digest, while the trial seed and workload digest must match the workload
itself. Admitted selections must be inside the supplied registered scenario/property universe, and
one selection digest may not be reused across trials.

Program and prompt identities are deliberately excluded from that equality. `program_version`,
`program_digest`, and `prompt_digest` are arm-specific provenance: the handwritten arm and the
DSPy arm are different strategies, so their program and prompt identities legitimately differ, and
requiring them to match would make every real comparison `not_comparable`. Each trial still
validates its own program and prompt identities strictly, and all three are retained in the trial
and in its canonical form, so each arm's provenance stays bound and auditable. Only the cross-arm
equality check is dropped.

A duplicate trial for one item, a selection reused across trials, a trial outside the registered
properties, or a malformed member fails closed as `ComparisonError`. A missing, unpaired,
cross-model, cross-configuration, cross-seed, cross-budget, or cross-workload trial fails closed as
`PairingIncomparable`, whose carried disposition is the closed non-success `not_comparable`. Only a
stable reason code crosses that boundary; no trial value, model text, or identity is echoed back.

## Measured metrics

Each arm summary reuses `evaluate_admission_trials` unchanged, so the exact TCI advisory metrics
(admission yield, registered-property coverage, invalid-selection burden, duplicate burden, and
human-review burden) are reported once and never recomputed. Alongside them the summary reports
exact aggregate and per-trial-maximum resource use: calls, input tokens, output tokens, and
elapsed milliseconds.

Quality deltas are signed rationals oriented so that a positive delta means the `dspy` arm is
better on that metric, which means lower-is-better metrics are negated. Resource deltas are signed
integers computed as `dspy - handwritten`. Every comparison is exact integer arithmetic: ratios
are compared by cross-multiplication and reduced to lowest terms, so no floating-point ordering
can influence a disposition. Input order cannot influence the result: permuted trials produce a
byte-identical canonical report and digest.

## Conservative gate

`ComparisonGate` is closed to a version, an ordered set of hard quality metrics, a nonnegative
`minimum_quality_advantage` rational, and a `minimum_resource_reduction` integer. `default_gate()`
declares `admission_yield`, `registered_property_coverage`, and `invalid_selection_burden` hard,
requires no minimum advantage, and requires a resource reduction strictly greater than one unit.

Precedence is fixed and documented:

1. if either arm has zero admissions, the result is `insufficient` with `no_admission`;
2. if every quality and resource delta is exactly zero, the result is `tied`;
3. `dspy_better` requires at least one hard quality metric to improve beyond
   `minimum_quality_advantage`, no hard quality metric to regress, and every resource metric to
   fall by more than `minimum_resource_reduction`;
4. `handwritten_better` requires the mirror image: at least one hard quality regression for
   `dspy`, no hard quality improvement, and every resource metric to rise by more than the
   threshold;
5. any hard quality regression without a compensating hard improvement is `insufficient` with
   `hard_quality_regression`;
6. anything else is `insufficient` with `gate_not_satisfied`.

Resource savings can never compensate for a quality regression, and no arm is named better from
latency or token savings alone: a 999-millisecond saving with unchanged quality yields
`insufficient` / `gate_not_satisfied`, never `dspy_better`. Non-hard quality metrics are reported
as measured deltas only.

`ComparisonReport` re-validates itself on construction and on parsing: the reported regressions
and improvements must match the sign of their deltas and be disjoint, `dspy_better` requires a
hard gain with no hard loss and a strict reduction in every resource metric, `tied` requires every
delta to be zero, and a reason may only be carried by `insufficient` and only from the closed
reason set. A report that contradicts its gate cannot be constructed or parsed.

## Registered-selection programs (TASK-022)

M3b asks each arm for something narrower than the M2 `ScenarioDesigner`: exactly one
already-registered TCI scenario and one property attached to it. `TCIScenarioSelection` is that
vocabulary, so TASK-022 adds one shared closed request/value boundary in
`adversarial_testing.model.selection_program` instead of reusing the open-ended
`ScenarioProposal`.

`SelectionRequest` carries exactly the workload item objective, the fixed item seed, the registered
scenario/property inventory, and the shared experiment, workload, model, configuration, and budget
identities. It cannot carry a target request, scenario mutation, executable, process limit, path,
credential, endpoint, evidence, oracle result, finding, or acceptance decision; unknown members,
duplicate or malformed inventory entries, oversized text and collections, nonlocal scope, and
identity drift are rejected at construction. `SelectionOutcome` is the matching closed value: one
terminal status, exact usage counts, an optional derived `TCIScenarioSelection`, and closed error
and rejection codes. Its `repr` is reduced to the disposition, so no raw model text, provider
response body, exception text, credential, or path can reach a log line.

`admit_selection` is the single admission function both arms share. It accepts only a closed answer
with one registered `scenario_id` and `property_id`, and it derives `proposal_digest` from the typed
request plus arm-specific provenance, so a model can never supply its own digest.

`HandwrittenSelectionProgram` performs exactly one bounded `LocalProviderAdapter` attempt through an
explicitly injected adapter and converts every provider, parse, validation, timeout, and
cancellation fault into a value-free outcome. `DspySelectionProgram` is the counterpart: a real
`dspy.Signature` (`SelectionTask`) and `dspy.Module` over an explicitly injected `dspy.BaseLM` with
caching and automatic retries disabled, admitting through the same `admit_selection`. Program and
prompt identities stay arm-specific (`ats-tci-selection-handwritten-v1` and
`ats-tci-selection-dspy-v1`), which is exactly the arm provenance the frozen comparison retains
without comparing. TASK-022 does not invoke MIPROv2 and does not compile or optimize a program.

## Paired-arm runner

`adversarial_testing.tci.comparison_run.run_paired_experiment` is the deterministic coordinator over
two injected arm capabilities. For each item of the committed eight-item workload it invokes each
arm exactly once, in workload order, under one shared model identity, configuration digest, budget
digest, registered inventory, and item seed; meters exact calls, input tokens, output tokens, and
elapsed milliseconds from one injected clock; converts success and every terminal non-success into
exactly one `ArmTrial`; and calls `compare_arms` only after complete pairing. A budget refusal is a
measured zero-call trial, and a faulting arm becomes a closed non-admission, so no model attempt is
ever silently dropped and admission yield cannot be inflated.

The runner coordinates typed values only. It cannot open a socket, discover an endpoint or
credential, execute TCI, launch a process, write evidence, call an oracle, inspect execution output,
accept a finding, or select a winning arm: it names no provider, adapter, compiler, optimizer,
evidence sink, or filesystem, and `tests/regression/test_m3b_run.py` proves that statically.
`PairedRunResult` holds the ordered attempts plus the frozen report and re-validates its own
coverage and workload binding.

## Running the later comparison

The coordinator-run activity supplies the observations this module refuses to produce: it supplies
the two arms and the declared budget to `run_paired_experiment`, which produces the `ArmTrial`
observations and the `compare_arms` report. The report is the only admissible summary of that run.
Accepting a finding, promoting an arm, or claiming a production result remains a separate
human-approved activity.

## Verification

```
python -m pytest tests/model/test_selection_program.py tests/optimization/test_dspy_selection_program.py tests/tci/test_comparison_run.py -q -p no:cacheprovider
python -m pytest tests/regression/test_m3b_run.py -q -p no:cacheprovider
python -m pytest tests/tci/test_comparison.py -q -p no:cacheprovider
python -m pytest tests/regression/test_m3b_comparison.py -q -p no:cacheprovider
python -m pytest tests -q -p no:cacheprovider
```

The DSPy selection test module is named `test_dspy_selection_program.py` because pytest 8 resolves
same-basename test modules to one top-level module name when the repository uses rootdir-relative
test discovery without package markers, and `tests/model/test_selection_program.py` already owns
that name.
