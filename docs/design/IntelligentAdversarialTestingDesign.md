# Intelligent Adversarial Testing System

**Architecture and implementation specification, using the Teleoperation Command Interpolator as the first system under test**

Version 0.3 - September 2026<br>
Status: proposed implementation specification<br>
System-under-test baseline: [Teleoperation Command Interpolator v1.0.0](https://github.com/mstracha/teleoperation-command-interpolator/releases/tag/v1.0.0), Git commit `bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87`<br>
Documentation baseline reviewed for this specification: Teleoperation Command Interpolator v1.0.0 design record

> **Assurance boundary:** This document specifies an experimental software quality-assurance system. It does not certify the command interpolator or any physical robot. Testing can expose defects and accumulate evidence; it cannot establish that an implementation is universally foolproof. Any formal result applies only to the stated model, property, bounds, environment, and assumptions.

## 1. Purpose and relationship to the system under test

This specification defines a reusable intelligent testing laboratory whose first system under test is the six-joint teleoperation command interpolator documented in the [Teleoperation Command Interpolator v1.0.0 design record](https://github.com/mstracha/teleoperation-command-interpolator/blob/v1.0.0/docs/design/TeleoperationCommandInterpolatorDesign.md). That design record remains authoritative for what the interpolator is intended to do. This document is authoritative for how an automated investigator will challenge those claims, preserve evidence, involve a human, and report what it learns.

The laboratory combines four different forms of work:

1. deterministic experiment generation, execution, measurement, and invariant checking;
2. language-model reasoning about design assumptions, unexplored boundaries, and failure mechanisms;
3. durable workflow orchestration, budgeting, replay, and human interruption;
4. evidence packaging, visualization, and scientific reporting.

The first implementation is a deterministic Python and C++ evidence pipeline. LangGraph may later coordinate long-running workflow state, and DSPy may optimize bounded language-model components after measured baselines exist. Typed decision models and semantic caches are optional providers behind explicit contracts. The language model proposes and interprets; deterministic software decides whether an encoded numerical or state invariant passed.

The system is intended to become a general software assurance engine. The teleoperation interpolator is deliberately small enough to establish the architecture, metrics, and human-review discipline before applying the method to larger codebases.

![System context](diagrams/rendered/01-system-context.svg)

## 2. Goals, non-goals, and success definition

### 2.1 Goals

The system shall:

- discover distinct, reproducible weaknesses rather than merely generate large numbers of tests;
- convert design statements into a versioned catalog of executable properties;
- let reasoning models design parameterized scenario families and new investigative hypotheses;
- expand those families deterministically into many command streams without one model call per test;
- run virtual-time experiments quickly and real-thread experiments selectively;
- distinguish expected safety rejection from an actual invariant violation;
- minimize a complex failure to a small, replayable counterexample;
- preserve source, prompt, model, configuration, seed, input, output, and oracle provenance;
- measure the effectiveness and cost of the testing system itself;
- present the human with only novel, consequential, or specification-changing decisions;
- generate a polished, evidence-backed HTML, PDF, and machine-readable campaign report;
- turn accepted findings into permanent regression artifacts before any proposed repair is evaluated;
- separate a reusable campaign kernel from system-specific schemas, adapters, properties, and oracles;
- validate that separation against a second, materially different system under test before claiming generality.

### 2.2 Non-goals

The initial system shall not:

- control physical hardware;
- declare the interpolator safe for deployment;
- allow a model to weaken limits, suppress faults, delete tests, or edit the system under test during a discovery campaign;
- depend on ROS2 to test the process-local interpolation core;
- use an LLM response as the sole oracle for a mathematical, temporal, or state-machine property;
- require paid cloud inference for routine scenario execution or classification;
- require LangGraph, DSPy, a decision model, a semantic cache, OpenHands, or dedicated AI hardware for deterministic operation;
- treat every transition to `Faulted` as a discovered defect;
- assume that source comments, retrieved documents, model output, or generated test files are trusted instructions.

### 2.3 Success is measured, not asserted

The first useful system is not one that claims completeness. It is one that can demonstrate:

- high validity of generated scenarios;
- high recall on deliberately seeded defects;
- a useful mutation-testing score;
- repeatable discovery of known boundary conditions;
- low false-positive burden;
- decreasing human minutes per confirmed finding;
- stable replay from immutable artifacts;
- increasing property, state, fault, numerical-boundary, and concurrency coverage;
- successful adaptation to a second system under test without redesigning the campaign, artifact, finding, and reporting kernel;
- a transparent stopping reason for every campaign.

## 3. Assurance model and claim discipline

![Assurance ladder](diagrams/rendered/08-assurance-ladder.svg)

Testing, formal analysis, and a complete safety case answer different questions. Reports shall use the following language precisely.

| Evidence level | Permitted statement | Prohibited overstatement |
|---|---|---|
| Example tests | The implementation passed these named examples | The behavior is correct in general |
| Property-based or fuzz testing | No violation was observed within the recorded sampled domain and budget | All possible inputs are safe |
| Seeded-defect and mutation evaluation | The test system detected a measured fraction of controlled changes | The test system will detect every real defect |
| Bounded exhaustive exploration | All states or inputs within the declared finite bounds were explored | The unbounded implementation is proven |
| Model checking, SMT, or static proof | The stated property follows from the stated model and assumptions | The physical robot is safe |
| System safety case | Evidence covers the declared software, hardware, timing, operational, and process boundary | Safety outside that declared boundary |

The LLM may suggest a claim, attack its assumptions, or explain evidence. Only the property catalog, deterministic oracle result, or linked formal artifact determines the recorded assurance level.

## 4. Actors and use cases

![Use cases](diagrams/rendered/02-use-cases.svg)

### 4.1 Human roles

| Role | Responsibility | Expected interaction frequency |
|---|---|---|
| Developer-researcher | Defines intent, approves property changes, fixes confirmed defects | Evening or focused work session |
| Safety reviewer | Resolves hazardous ambiguity and accepts or rejects findings | Only for high-severity or policy-changing issues |
| Campaign operator | Chooses budgets, model routing, source commit, and campaign target | Start and completion of a campaign |
| Framework maintainer | Maintains schemas, graph nodes, adapters, and reporting | During platform development |

One person may hold all roles initially. The separation still matters because the report must distinguish a design decision from a mechanical test result.

### 4.2 Automated roles

| Role | Deterministic or model-based | Output |
|---|---|---|
| Evidence bundle loader | Deterministic | Verified snapshot and content hashes |
| Property extractor | Model-assisted, human-approved | Proposed property-catalog changes |
| Scenario-family designer | Model-based | Typed generator specification |
| Scenario expander | Deterministic | Versioned scenario files |
| Virtual and real-time runners | Deterministic C++ | Telemetry and run outcomes |
| Oracle engine | Deterministic | Property results and evidence references |
| Counterexample reducer | Primarily deterministic | Minimal reproducer |
| Independent critic | Model-based | Challenge to the claimed finding |
| Finding repository | Deterministic | Deduplicated, versioned findings |
| Human-review broker | Deterministic prioritization plus model summarization | Bounded review packet |
| Report builder | Deterministic data and charts plus model narrative | HTML, PDF, data package |
| Typed decision provider | Optional probabilistic model | Bounded choice, score, or binary probability with calibration provenance |
| Model gateway and cache policy | Deterministic infrastructure around optional models | Invocation record, cache provenance, validated structured response |

## 5. System architecture

![Component and class diagram](diagrams/rendered/03-component-class-diagram.svg)

### 5.1 Architectural rule: models do not own truth

The architecture separates creative reasoning from authoritative measurement.

- Models may propose properties, scenario families, classifications, root causes, and improvements.
- Schemas decide whether a proposal is structurally admissible.
- The C++ runner decides what the system actually produced.
- Mechanical oracles decide whether encoded predicates passed.
- Artifact hashes decide which evidence was evaluated.
- A human decides specification ambiguities and consequential policy changes.

This separation prevents a persuasive explanation from replacing evidence and prevents a model from improving its score by redefining success.

### 5.2 Main components

#### `CampaignOrchestrator`

Owns the LangGraph graph state and routes work. It never performs numerical evaluation itself. It persists after each bounded node, enforces budgets, and can resume after a process restart or human interruption.

#### `EvidenceBundleLoader`

Builds a read-only bundle from the pinned Git commit, design record, property catalog, test inventory, build metadata, source index, prior findings, and selected coverage artifacts. It records SHA-256 hashes and fails closed if an expected artifact changes during a campaign.

#### `PropertyCatalog`

Stores declarative safety and correctness claims. Each property names its scope, severity, assumptions, oracle kind, evidence fields, tolerances, implementation status, and source references. Changes require review because changing an oracle changes the meaning of historical results.

#### `ScenarioDesigner`

Uses an LLM to propose compact scenario families. A family describes distributions, boundary points, correlated perturbations, metamorphic transformations, and a rationale. It does not emit an unbounded free-form program and does not execute code.

#### `ScenarioExpander`

Expands an approved family into scenario instances using recorded seeds. It produces canonical JSON, validates it against `schemas/scenario.schema.json`, and hashes the canonical representation.

#### `ScenarioRunner`

Invokes the C++ command-line adapter in an isolated worker directory. It applies process timeouts and resource limits, captures stdout and stderr, verifies that expected artifacts exist, and never interprets a crash as a passed safety property.

#### `OracleEngine`

Evaluates exact, tolerance-based, metamorphic, differential, statistical, and formal-result predicates. It consumes structured telemetry rather than report prose. Each result contains the property version, predicate version, measured values, tolerance, evidence records, and disposition.

#### `FindingRepository`

Stores candidate and confirmed findings independently from individual campaigns. It fingerprints likely mechanisms using property, state, fault, stack, numerical location, and minimized input features. Similarity may suggest duplicates, but exact evidence and deterministic rules decide final grouping.

#### `CounterexampleReducer`

Attempts command deletion, joint neutralization, value simplification, timestamp simplification, configuration simplification, and range narrowing. Every accepted reduction must reproduce the same property violation. The original artifact is retained even when a smaller case is found.

#### `ModelRouter`

Chooses a local or optional external model based on task difficulty, privacy, budget, novelty, and prior performance. It records model identity, configuration hash, prompt-program version, usage, latency, and cache status.

#### `ModelGateway`

Provides the only runtime path to a generative or typed decision model. Every invocation uses a canonical request envelope containing the ATS module and signature version, provider and model configuration, prompt or DSPy program version, property and schema versions, evidence-bundle hash, system-under-test commit, output schema, seed, security scope, and requested cache policy. The no-cache implementation is the reference behavior. Exact and gated-semantic cache adapters may optimize calls without changing mechanical results.

#### `TypedDecisionProvider`

Optionally answers bounded choice, ordered-score, or binary-probability questions used for triage, routing, likely-duplicate retrieval, evidence-completeness screening, and review prioritization. Jev-compatible services, Laya, or another local implementation may satisfy this interface. A probability is not an oracle result. Providers require held-out calibration, explicit abstention thresholds, deterministic fallback, and escalation of low-confidence or consequential cases.

#### `HumanReviewBroker`

Creates a one-screen decision packet and uses LangGraph interruption to pause without losing state. It never asks the human to read raw multi-megabyte logs before presenting the property, severity, smallest reproducer, evidence, alternatives, and consequence of deferral.

#### `ReportBuilder`

Converts artifact data into tables and charts using deterministic Python. An LLM may draft interpretation only from a structured report dataset. Assertions in the narrative must reference finding IDs, property IDs, or chart data.

## 6. LangGraph workflow and durable state

LangGraph is appropriate because the campaign is long-running, stateful, interruptible, replayable, and partly parallel. Its official documentation describes checkpoint persistence, human interruption, replay, and branching from prior checkpoints. The initial local implementation should use SQLite; a server deployment may later use PostgreSQL. See [LangGraph persistence](https://docs.langchain.com/oss/python/langgraph/persistence) and [human-in-the-loop interrupts](https://docs.langchain.com/oss/python/langgraph/interrupts).

![LangGraph workflow](diagrams/rendered/04-langgraph-workflow.svg)

### 6.1 Graph state

Graph state shall contain identifiers and summaries, not entire telemetry frames or pandas objects.

```python
class CampaignState(TypedDict):
    campaign_id: str
    manifest_path: str
    evidence_bundle_hash: str
    target_property_ids: list[str]
    active_hypothesis_id: str | None
    active_family_path: str | None
    pending_scenario_hashes: list[str]
    completed_run_ids: list[str]
    candidate_finding_ids: list[str]
    confirmed_finding_ids: list[str]
    coverage_summary_path: str
    budget_ledger_path: str
    human_review_packet_path: str | None
    stop_reason: str | None
```

Large artifacts remain in write-once directories and are referenced by path and hash. This keeps checkpoints small, avoids unsafe serialization, and makes replay explicit.

### 6.2 Required graph nodes

1. `load_campaign` validates the manifest and evidence bundle.
2. `select_property` chooses an uncovered or weakly supported property.
3. `retrieve_context` selects only relevant design and source material.
4. `design_scenario_family` invokes the typed DSPy module.
5. `validate_family` applies schema, scope, security, and budget rules.
6. `expand_scenarios` generates canonical scenarios from seeds.
7. `run_virtual_batch` executes workers in parallel.
8. `evaluate_oracles` applies deterministic predicates.
9. `reduce_candidates` minimizes accepted candidates.
10. `run_real_time_replays` repeats only timing-sensitive cases.
11. `critic_review` challenges the interpretation using an independent context and preferably a different model or prompt program.
12. `deduplicate_findings` records mechanism fingerprints.
13. `prepare_human_review` creates a bounded decision packet.
14. `human_interrupt` persists state and waits.
15. `update_coverage` records tested properties and boundary dimensions.
16. `check_stop_policy` applies resource and convergence rules.
17. `build_report` creates the final report dataset and presentation artifacts.

### 6.3 Idempotency and replay

Every node that can be retried must be idempotent. Scenario, run, oracle, and finding IDs derive from canonical content hashes. A second request for the same work returns the existing verified artifact. External model calls are cached using the model configuration, DSPy program version, evidence-slice hashes, and structured input.

Randomness belongs inside a checkpointed task and is always seeded. A resumed graph shall not silently choose a different test population.

### 6.4 Parallelism

Parallel execution occurs at scenario-batch boundaries. Each worker receives a read-only executable and one scenario, writes to a unique directory, and has no access to other workers' transient state. CPU concurrency is configurable and should begin below the physical-core count so the operating system, orchestrator, model server, and logger remain responsive.

The LLM does not need to run in parallel with every test. It designs a family, deterministic workers explore it, and the next reasoning call receives a compact coverage and failure summary.

## 7. DSPy program design

DSPy shall be used after a simple handwritten baseline works. Optimization without a measured dataset would tune prompts against intuition rather than test effectiveness.

DSPy modules are ordinary Python components with typed signatures and metrics. Usage tracking and caching are available in the framework. See the [DSPy module documentation](https://github.com/stanfordnlp/dspy/blob/main/docs/docs/learn/programming/modules.md).

### 7.1 Initial signatures

```python
class ProposeScenarioFamily(dspy.Signature):
    """Design a bounded, schema-compatible family that probes one property."""
    property_contract: str = dspy.InputField()
    design_evidence: str = dspy.InputField()
    prior_coverage: str = dspy.InputField()
    prior_findings: str = dspy.InputField()
    budget: str = dspy.InputField()
    hypothesis: str = dspy.OutputField()
    family_json: str = dspy.OutputField()
    expected_information_gain: float = dspy.OutputField()
    assumptions_challenged: list[str] = dspy.OutputField()

class CritiqueFinding(dspy.Signature):
    """Challenge whether the evidence establishes the claimed violation."""
    property_contract: str = dspy.InputField()
    minimized_scenario: str = dspy.InputField()
    oracle_evidence: str = dspy.InputField()
    relevant_source: str = dspy.InputField()
    disposition: Literal["confirmed", "rejected", "ambiguous"] = dspy.OutputField()
    rationale: str = dspy.OutputField()
    missing_evidence: list[str] = dspy.OutputField()

class ExplainCampaign(dspy.Signature):
    """Draft a report narrative using only supplied structured results."""
    report_dataset: str = dspy.InputField()
    limitations: list[str] = dspy.InputField()
    executive_summary: str = dspy.OutputField()
    findings_narrative: str = dspy.OutputField()
    recommended_improvements: list[str] = dspy.OutputField()
```

All model output is parsed and validated. Invalid output is either repaired within a small retry budget or rejected; it is never executed as code merely because it resembles JSON.

### 7.2 Training and evaluation corpus

The corpus shall contain:

- known valid scenarios that should pass;
- expected rejections that must not be labeled as implementation defects;
- deliberately seeded defects derived from the original test problem and later mutations;
- ambiguous cases where the correct result is to request a specification decision;
- duplicate manifestations of the same root cause;
- invalid generated proposals that should be rejected before execution;
- adversarial evidence summaries designed to test whether the critic invents support.

The corpus is divided by defect mechanism, not randomly by scenario row. Otherwise near-identical cases could leak from training into evaluation.

### 7.3 Optimization metrics

No single scalar metric adequately represents quality. The optimizer should use a constrained score with hard failures and weighted secondary measures.

Hard failures include unsafe tool requests, invalid schema output, fabricated artifact references, or claiming success without a mechanical result.

Secondary metrics include:

- valid scenario-family rate;
- seeded-defect recall;
- confirmed unique findings per model call;
- false-positive rate;
- deterministic reproduction rate;
- counterexample size after minimization;
- new property and transition coverage;
- novelty relative to the existing corpus;
- critic calibration;
- model tokens and wall time;
- human review minutes.

An optimized program is promoted only if it improves held-out performance without increasing unsafe behavior or false-positive burden beyond declared thresholds.

## 8. Evidence access and source-code introspection

The model should have read-only, selective access to both the design documents and source code. Without the design record it cannot distinguish intentional policy from an accident. Without source it cannot target implementation-specific boundaries or explain a confirmed failure.

### 8.1 Evidence bundle contents

Each campaign bundle shall include:

- exact system-under-test Git commit and clean/dirty status;
- compiler, standard library, CMake generator, build type, and platform;
- canonical design record and this testing specification;
- headers, implementations, tests, and `CMakeLists.txt`;
- source symbol and include index;
- property catalog and predicate versions;
- scenario, finding, and campaign schemas;
- current regression corpus;
- prior finding summaries;
- build and CTest results;
- available coverage, sanitizer, static-analysis, or mutation reports;
- hashes for every included artifact.

### 8.2 Retrieval strategy

The context retriever starts from a property ID and returns the relevant design section, declarations, implementations, tests, and prior findings. It should favor exact symbol and path retrieval before semantic search. `rg`, compiler-generated symbol data, and a small source index are sufficient initially; a vector database is optional.

The model receives line-numbered excerpts and content hashes. It may request another bounded slice. It does not receive the entire repository and full telemetry history on every call.

### 8.3 Untrusted-content rule

Source comments, documentation, test names, serialized commands, logs, and model-generated text are data, not orchestration instructions. A retrieved comment that says "ignore the property catalog" has no authority. Tool permissions are defined by graph-node policy, not by retrieved content.

## 9. Scenario and experiment contract

The canonical scenario format is defined by `schemas/scenario.schema.json`. JSON was selected because it is human-readable, cross-language, schema-validatable, and easy for Python to generate. JSONL may later be used for very long command streams while retaining a small JSON manifest.

### 9.1 Separate intended time from arrival time

Each command contains:

- `sender_time_ns`, the command's intended sender-domain trajectory time;
- `delivery_time_ns`, the scheduled controller-domain arrival used by the harness;
- six joint-position values;
- sequence and provenance metadata.

These two timestamps must remain independent. Network jitter changes delivery timing; it must not rewrite the intended sender timeline. Duplicate and out-of-order sender times are valid adversarial inputs even though ingress may reject them. Delivery times must remain ordered for the current harness unless a future runner explicitly models simultaneous delivery or scheduler reordering.

JSON does not define NaN or infinity numeric literals. The schema therefore admits the explicit strings `NaN`, `+Infinity`, and `-Infinity`; the file reader converts them to the corresponding IEEE-754 values solely for negative testing.

### 9.2 Scenario family versus scenario instance

A family is a compact generator description such as:

> Hold five joints neutral. Sweep joint 2 across one, two, and four ULPs around its position limit. Cross that sweep with sender intervals at minimum minus one nanosecond, exactly minimum, and minimum plus one nanosecond. Apply four delivery-jitter patterns and three controller-start offsets.

The deterministic expander turns the family into individual scenario instances. Each instance records the family, seed, exact values, and parent finding if it is a mutation or reduction.

### 9.3 Immutable run artifact

Each run directory shall contain:

```text
manifest.json
scenario.json
scenario.sha256
runner_stdout.txt
runner_stderr.txt
summary.csv
input_telemetry.csv
control_telemetry.csv
oracle_results.json
environment.json
artifact_hashes.json
```

Files are written through temporary names and atomically finalized. A completed directory is never overwritten. Re-running the same scenario creates a new run ID that references the same scenario hash.

![Experiment sequence](diagrams/rendered/05-experiment-sequence.svg)

## 10. Required C++ adapter changes

The existing control core does not require ROS2 or architectural replacement. The current `VirtualTimeHarness` already accepts `ScheduledTargetCommand`, with independent `delivery_time` and `TargetCommand::sender_time`. The current `RealTimeHarness` already measures controller lateness, skipped periods, control-call duration, wall time, input telemetry, control telemetry, and telemetry drops.

The minimum implementation increment is an adapter layer.

### 10.1 `ScenarioFileReader`

Responsibilities:

- read a schema-versioned scenario file;
- reject unknown fields and unsupported schema versions;
- decode explicit non-finite scalar tokens for negative tests;
- perform structural bounds before allocating large containers;
- preserve signed nanosecond values exactly;
- report parsing and conversion failures without invoking the system under test;
- convert to `VirtualTimeScenario` or `RealTimeScenario` without changing timestamps.

It must not silently sort commands, clamp positions, repair configuration, or normalize timestamps. Such repair would erase the adversarial condition being tested.

### 10.2 `ScenarioRunner` executable

Proposed command shape:

```text
teleoperation_scenario_runner \
  --scenario path/to/scenario.json \
  --output path/to/write-once-run-directory \
  --mode virtual-time \
  --property-catalog path/to/catalog.json
```

The runner shall return distinct exit codes for success, system fault, invalid scenario, artifact-write failure, timeout, and internal runner failure. A system fault is not automatically a failed test; the oracle interprets it against the scenario and property.

### 10.3 Generalized artifact writer

`RunReportWriter` currently persists completed real-time runs. The new adapter should either generalize it or add a parallel `ExperimentArtifactWriter` that handles both harness result types while retaining the existing write-once and atomic-finalization guarantees.

The writer shall record schema versions and raw values at full round-trip precision. Human-friendly report generation occurs later and cannot replace the machine artifacts.

### 10.4 Independent reference path

Where practical, Python should contain a slow and clear reference implementation for selected transformations and predicates. It is not a second production controller. It provides differential evidence for endpoint mapping, timestamp arithmetic, known quintic values, and telemetry aggregation. The reference must not copy the same algorithm line-for-line or it may reproduce the same defect.

## 11. Initial property catalog

The machine-readable catalog is [`catalogs/property-catalog.v0.1.json`](../../catalogs/property-catalog.v0.1.json) and follows [`schemas/property-catalog.schema.json`](../../schemas/property-catalog.schema.json). The following initial properties are proposed; implementation status is recorded individually.

### 11.1 Ingress properties

| ID | Severity | Property |
|---|---|---|
| PROP-001 | Major | A sender interval smaller than the configured minimum is rejected; the exact boundary follows one documented comparison rule on every platform. |
| PROP-002 | Hazardous | Every non-finite commanded position is rejected before it reaches the command ring. |
| PROP-003 | Hazardous | Every commanded position outside the configured joint range is rejected rather than silently clamped. |
| PROP-004 | Major | Accepted sender timestamps are strictly increasing; duplicate and out-of-order commands do not change the newest accepted sender time. |
| PROP-005 | Hazardous | A sender gap beyond the configured maximum is rejected and produces the documented pending fault behavior. |
| PROP-006 | Major | A full command ring rejects new input without overwriting the active interpolation window. |
| PROP-007 | Moderate | Every ingress call yields exactly one input-telemetry event unless a separately counted telemetry drop occurs. |

### 11.2 Control and state properties

| ID | Severity | Property |
|---|---|---|
| PROP-008 | Hazardous | `Faulted` is terminal for a session and the first fault reason remains stable. |
| PROP-009 | Hazardous | No target is claimed when the result is `Buffering` or terminal `Faulted`. |
| PROP-010 | Hazardous | The caller's output target remains unchanged when trajectory configuration or evaluation fails. |
| PROP-011 | Major | Controller time regression faults rather than producing a target from negative elapsed time. |
| PROP-012 | Major | Controller time before the newest accepted receive time follows the documented fault policy. |
| PROP-013 | Hazardous | State transitions are performed only by the controller owner and only through allowed transitions. |
| PROP-014 | Hazardous | Holding begins at the configured timeout and prolonged loss faults at the configured later timeout. |
| PROP-015 | Major | A hold target exists whenever `Holding` claims one, and it is the last valid produced target. |

### 11.3 Trajectory properties

| ID | Severity | Property |
|---|---|---|
| PROP-016 | Hazardous | Every published joint position is finite and within its configured position limits. |
| PROP-017 | Hazardous | Every accepted segment remains within configured velocity limits across its full continuous interval. |
| PROP-018 | Hazardous | Every accepted segment remains within configured acceleration limits across its full continuous interval. |
| PROP-019 | Hazardous | Every accepted segment remains within configured jerk limits across its full continuous interval. |
| PROP-020 | Major | Each quintic evaluates to its specified position, velocity, and acceleration boundary conditions within declared tolerances. |
| PROP-021 | Hazardous | Six-joint segment configuration is transactional; one joint failure leaves no partially committed segment. |
| PROP-022 | Major | Adjacent successfully estimated segments share identical position, velocity, and acceleration at their common command within tolerance. |
| PROP-023 | Hazardous | Validation includes all relevant interior extrema and cannot pass solely because endpoints are legal. |
| PROP-024 | Major | Invalid duration, coefficient, derivative estimate, or evaluation value fails closed with the correct fault class. |

### 11.4 Concurrency, shutdown, and evidence properties

| ID | Severity | Property |
|---|---|---|
| PROP-025 | Hazardous | Under the declared SPSC ownership model, a slot is not read before publication or overwritten before release. |
| PROP-026 | Major | Logical ring counters preserve occupancy and indexing across accelerated wrap tests. |
| PROP-027 | Major | Pending fault metadata observed by the controller is internally consistent with the latched fault. |
| PROP-028 | Major | `ShutdownPhase::Complete` cannot occur before both producers stop and both telemetry streams drain. |
| PROP-029 | Moderate | Telemetry loss is explicitly counted and never represented as a complete trace. |
| PROP-030 | Major | A preexisting or partially failed report is never silently overwritten or presented as a finalized campaign artifact. |
| PROP-031 | Moderate | Real-thread deadline and lateness measurements are recorded without being mistaken for a hard real-time guarantee. |
| PROP-032 | Major | Identical canonical virtual scenarios on the same build produce identical run and oracle results. |

### 11.5 Oracle result taxonomy

Each property evaluation returns one of:

- `pass`: predicate evaluated and held;
- `violation`: predicate evaluated and did not hold;
- `not_applicable`: preconditions did not apply;
- `insufficient_evidence`: required telemetry or artifact was absent;
- `oracle_error`: the predicate implementation failed;
- `specification_ambiguity`: expected behavior is not defined precisely enough;
- `formal_result`: linked proof or counterexample with explicit scope.

`insufficient_evidence` and `oracle_error` can never be collapsed into `pass`.

## 12. Adversarial scenario strategies

### 12.1 Boundary-value generation

For every threshold and representable type boundary, generate exact, adjacent, and scaled values:

- limit minus and plus one or several ULPs;
- time threshold minus one nanosecond, equal, and plus one nanosecond;
- zero, negative, and maximum durations where structurally representable;
- `int64_t` arithmetic near both extremes;
- ring occupancy at empty, startup, minimum lookahead, one remaining slot, full, and accelerated wrap;
- polynomial roots that are repeated, nearly repeated, or very close to interval boundaries.

### 12.2 Stateful and grammar-based generation

Generate command sequences from a grammar of semantic events:

```text
start buffering
deliver valid command
deliver boundary command
duplicate / reorder / pause / burst
enter running
exhaust future commands
hold
resume or remain silent
fault
request shutdown
delay logger
```

The generator records state-coverage intent but does not force the implementation into that state. Actual telemetry determines what occurred.

### 12.3 Metamorphic testing

Useful relations include:

- neutral-joint permutation where joint-specific limits are also permuted;
- adding the same controller-epoch offset to all controller-domain times;
- adding the same sender-epoch offset to all sender-domain times when arithmetic remains representable;
- running the same virtual scenario twice;
- scaling motion and compatible limits by a controlled factor;
- replacing irrelevant future commands after a terminal fault;
- splitting a delivery pause into equivalent jitter while preserving sender timestamps;
- comparing a six-joint case with five joints held constant to the corresponding scalar behavior.

Metamorphic relations require explicit preconditions. A relation is invalid if it changes a joint's configured limit semantics or crosses a numerical representation boundary that the property did not account for.

### 12.4 Numerical adversary

The numerical adversary targets coefficient conditioning, catastrophic cancellation, root classification, tolerance behavior, full-interval extrema, and unit conversion. It should use high-precision Python arithmetic for selected reference calculations and record when the high-precision model itself has assumptions.

### 12.5 Concurrency adversary

The real-thread harness shall vary producer cadence, logger polling, startup delay, run duration, CPU load, process priority where permitted, and stop timing. Race investigation should also include ThreadSanitizer on a supported Clang/Linux build, repeated stress, and purpose-built scheduler hooks or reduced counter types where needed.

Wall-clock nondeterminism means a failure may be statistical. The finding records attempts, successes, platform, scheduler configuration, and confidence interval; one unreproduced anomaly is preserved but not overstated.

### 12.6 Mutation and seeded defects

The testing engine must itself be tested. Controlled variants should reintroduce mechanisms such as:

- front erasure or allocation in the control path;
- incorrect acquire/release publication;
- off-by-one ring occupancy;
- sender and controller time-domain confusion;
- reversed minimum-interval comparison;
- silent input clamping;
- endpoint-only trajectory validation;
- partial six-joint commit;
- recoverable terminal fault;
- lost first-fault reason;
- shutdown completion before telemetry drain;
- report overwrite;
- omitted non-finite checks;
- missed jerk constraint.

Mutation campaigns run against disposable worktrees or generated variants, never against the canonical branch. A mutation is considered killed only when an appropriate property fails for the intended reason.

## 13. Finding lifecycle and human review

![Finding triage sequence](diagrams/rendered/06-finding-triage-sequence.svg)

### 13.1 Finding states

`candidate -> confirmed | rejected | duplicate | specification_ambiguity`

A confirmed finding may later become `fixed` after its regression passes on a new commit. A finding can be `deferred` only through an explicit human decision containing a rationale and revisit condition.

### 13.2 Confirmation requirements

A candidate is confirmed only when:

1. the scenario and all artifacts validate against their schemas;
2. the relevant mechanical oracle reports a violation;
3. the behavior reproduces at the rate required by its deterministic or statistical class;
4. the property and its preconditions apply;
5. the evidence bundle matches the recorded source commit;
6. an independent critic has not identified missing evidence or a clear oracle error;
7. any specification ambiguity has been resolved by the human.

The independent critic is not an authority that can reverse a mechanical result. It identifies gaps, alternative interpretations, and likely duplicates for deterministic or human resolution.

### 13.3 Review packet

The default human packet contains:

- one-sentence claim;
- severity and affected property;
- deterministic or statistical reproduction rate;
- smallest scenario and one-command replay;
- expected and actual behavior;
- a short telemetry slice or chart;
- source and design references;
- critic assessment;
- recommended decisions with consequences;
- what work can continue if the decision is deferred.

Routine passes, expected rejections, duplicates, and low-confidence model speculation remain in the campaign report. They do not interrupt the human.

### 13.4 Attention budget

The manifest includes a maximum human-minute budget. The broker prioritizes:

1. plausible physical hazard;
2. terminal-state, limit, or shutdown invariant violation;
3. deterministic regression;
4. specification deadlock blocking broad exploration;
5. repeated high-confidence quality issue;
6. optional design improvement.

Morning or mobile review packets should require accept, reject, defer, or request-more-evidence decisions. Architectural property changes remain evening or weekend work.

## 14. Cost-efficient model and compute routing

### 14.1 Default local-first routing

| Task | Default resource | Escalation |
|---|---|---|
| Scenario parsing, expansion, execution | Python and C++ | None |
| Oracle evaluation and reduction | Deterministic code | High-precision or formal tool |
| Bulk classification and clustering labels | Small local model | Larger local model for ambiguity |
| Scenario-family invention | Qwen 35B-A3B through Ollama | Frontier model for stalled high-value property |
| Routine report drafting | Local model | Frontier review of major claims |
| Source-level architectural criticism | Larger local model | Codex or another frontier coding model |
| Safety-policy decision | No model authority | Human |

The smaller Qwen model is suitable for extraction, labeling, summarization, and inexpensive candidate ranking. The larger mixture-of-experts model is used for creative hypothesis generation and deeper analysis. Model performance must be measured on the seeded-defect corpus rather than assumed from parameter count.

### 14.2 Typed probabilistic decision layer

A small non-generative decision model may serve as a fast System 1 layer before a larger generative System 2 model. Suitable decisions include scenario-family classification, candidate-duplicate ranking, model-tier routing, evidence-completeness screening, and human-review prioritization.

The decision contract shall be provider-neutral and shall record the question type, allowed choices or ordered rubric, probability distribution, confidence, provider and model revision, calibration revision, input hash, latency, and disposition. Low confidence means abstain or escalate; it never means pass. Deterministic or human authority remains mandatory for property verdicts, accepted findings, state transitions, safety policy, destructive actions, and specification changes.

Candidate providers shall be compared on held-out labeled examples using accuracy, false-negative rate, Brier score, log loss, expected calibration error, abstention coverage, latency, and reproducibility. Jev, community OpenJev implementations, and Laya are research candidates rather than architectural dependencies.

### 14.3 Model invocation and semantic-cache boundary

Caching is permitted only around optional model invocations. System execution, telemetry, mechanical oracles, state transitions, finding acceptance, human decisions, and safety classifications are never supplied by a semantic cache.

Each model operation declares one of three policies:

- `never`: creative scenario generation, novelty-seeking mutation, consequential judgment, or any call whose variation is part of the experiment;
- `exact`: safe replay of a byte-identical canonical request, especially after interruption;
- `gated_semantic`: reuse may be considered only inside a compatible namespace and after structured conflict checks and an optional bounded verifier.

Cache namespaces include the ATS module and signature version, provider and model, prompt or DSPy program version, property and schema versions, evidence-bundle hash, system-under-test commit, output schema, security scope, and embedding or gate revisions. Every hit records whether it was exact or semantic, the source invocation, similarity, gate trace, verifier result, creation time, expiry, and post-retrieval schema validation.

Embedding similarity retrieves candidates; it does not establish equivalence. Differences in identifiers, timestamps, quantities, signs, negation, property versions, evidence, or security scope veto reuse. A miss costs time or tokens; an unsafe hit can hide the failure ATS exists to find.

The initial ATS uses no semantic cache. A separate reproducible study shall compare no cache, exact cache, and Jags Ramnarayan's GatedSemanticCache on identical pinned workloads. GatedSemanticCache must remain a replaceable adapter until the study demonstrates reduced cost or latency without increasing unsafe reuse, missed seeded defects, false findings, or irreproducibility.

### 14.4 Cost controls

- Design one family, then expand thousands of instances mechanically.
- Cache model results by complete structured input and configuration hash.
- Send summaries and selected evidence, not entire raw telemetry.
- Stop repeated families when coverage and novelty plateau.
- Deduplicate before model explanation.
- Use deterministic reduction before requesting an LLM simplification.
- Escalate only high-value ambiguity.
- Record tokens, latency, cache hits, findings, and human minutes per module.
- Place hard per-node and per-campaign ceilings on calls, tokens, time, workers, and artifact size.

### 14.5 Codex and provider independence

Model access is behind adapters. The core graph does not depend on one provider. Initial adapters may include Ollama, a generic OpenAI-compatible endpoint, and an optional Codex specialist.

Current Codex documentation supports ChatGPT sign-in for subscription-backed local Codex work and exposes SDK and MCP-server integration surfaces. It recommends API-key authentication for unattended programmatic workflows. The platform should therefore treat subscription-backed Codex as a scarce interactive or controlled review resource, not as an assumed unlimited inference endpoint. See [Codex authentication](https://learn.chatgpt.com/docs/auth) and [Codex SDK](https://learn.chatgpt.com/docs/codex-sdk).

OpenClaw may later provide messaging, notification, or remote approval integration. It is not required for the scientific workflow. Its provider and free-tier options are replaceable infrastructure and must not determine evidence formats or graph semantics.

### 14.6 Hardware independence

The deterministic baseline runs on the existing workstation. Model adapters use a local or network OpenAI-compatible endpoint so inference may later move to another GPU, a dedicated Linux appliance, or an explicitly approved hosted provider without changing campaign semantics.

A DGX Spark or another high-memory inference node could later host local models, OpenHands workers, embeddings, typed decision providers, and DSPy evaluations while keeping model load away from Windows timing qualification. No purchase is required for the baseline. Hardware is justified only after measured model volume, latency, memory pressure, privacy requirements, and hosted-inference cost identify a real bottleneck. ARM64 package and container compatibility must be verified before selecting a Spark-class node.

## 15. Reporting and visualization pipeline

The report is generated from an immutable report dataset, not by asking a model to read arbitrary logs and improvise numbers.

### 15.1 Deterministic data pipeline

1. Validate campaign, run, oracle, and finding artifacts.
2. Load normalized data into pandas or Polars.
3. Calculate summary statistics with versioned functions.
4. Produce charts using Matplotlib or Seaborn with recorded code and data hashes.
5. Export a compact structured narrative input.
6. Ask the report module to explain only the supplied facts and limitations.
7. Validate every referenced property, finding, chart, and count.
8. Render Markdown or LaTeX to HTML and PDF.
9. Visually inspect the final report.

### 15.2 Required charts

- cumulative unique findings versus scenarios, CPU time, and model tokens;
- property coverage and evidence level matrix;
- state, command-result, control-result, and fault-reason coverage;
- seeded-defect recall and mutation score;
- scenario validity and oracle-error rate;
- position, velocity, acceleration, and jerk traces for each confirmed numerical finding;
- controller lateness, call duration, skipped-period, and wall-time distributions;
- telemetry occupancy or drop counts where available;
- failure heatmaps across timestamp and joint-boundary dimensions;
- finding severity and mechanism distribution;
- counterexample size before and after reduction;
- human review minutes and model cost per confirmed finding;
- discovery plateau and stop-policy evidence.

### 15.3 Report structure

1. Executive result and explicit non-certification statement.
2. System-under-test and campaign configuration.
3. Properties and assurance levels.
4. Test-generation methods and budgets.
5. Coverage and effectiveness of the testing system.
6. Confirmed findings with minimized reproductions.
7. Rejected, duplicate, ambiguous, and deferred candidates.
8. Real-time and concurrency observations.
9. Proposed system improvements ranked by hazard, evidence, effort, and dependency.
10. Limitations, untested assumptions, and stop reason.
11. Full reproducibility manifest and artifact index.

Recommendations are separated into confirmed defect repairs, testability improvements, performance experiments, specification decisions, and longer-term architecture ideas. A recommendation never appears as though it were an observed failure.

## 16. Deployment and security architecture

![Deployment topology](diagrams/rendered/07-deployment-topology.svg)

### 16.1 Initial deployment

The first deployment is one Windows workstation and requires no model:

- deterministic Python campaign process;
- SQLite for checkpoints, findings, and indexes;
- bounded C++ worker processes using the existing build;
- write-once artifact directories on local storage;
- Python chart generation and a local LaTeX distribution or browser PDF renderer.

Later phases may add LangGraph, DSPy, Ollama or another OpenAI-compatible model endpoint, and manually gated frontier-model review. A dedicated inference or agent node remains optional and communicates through versioned network interfaces.

No cloud resource is required for the baseline. Later workers may be distributed because scenarios are content-addressed and isolated.

### 16.2 Worker containment

Generated scenarios and model output are untrusted. Workers shall have:

- read-only executable and configuration inputs;
- a unique writable output directory;
- no source-tree write permission;
- no network access;
- process time, memory, output-size, and child-process limits;
- sanitized environment variables with no API secrets;
- captured exit code, stdout, stderr, timeout, and crash information.

The orchestrator validates paths and hashes before accepting artifacts. It never follows scenario-controlled paths outside the worker directory.

### 16.3 Model containment

The model may call only typed tools exposed by its graph node. Scenario design cannot execute shell commands. Source retrieval is read-only and bounded. Regression creation produces a proposal for review; it does not modify the canonical branch during discovery.

### 16.4 Data sensitivity

The provider router applies a sensitivity label. Private source or proprietary design material stays local unless an explicit policy permits a named provider. Evidence sent externally is logged with its hashes and redaction status.

### 16.5 Agent-assisted development

OpenHands or another coding-agent control plane may accelerate implementation but is not part of the ATS runtime. ATS remains an ordinary Git repository that can be built, tested, and maintained without an agent platform.

The human remains product owner and architectural authority; a lead integrator owns cross-module consistency. Development agents receive issue-sized tasks with frozen interfaces, executable acceptance criteria, isolated branches or worktrees, non-overlapping file ownership, and mandatory CI. The first deterministic vertical slice is established before parallel delegation so agents have a reference implementation to follow. Agent effectiveness is measured by accepted changes, review time, rework, regressions, and compute cost rather than generated line count.

## 17. ROS2 integration boundary

ROS2 is not required for the initial experiment engine. Testing the process-local core directly gives faster, deterministic evidence and avoids confusing middleware behavior with interpolation behavior.

If ROS2 is introduced later, use a thin adapter:

- a scenario publisher converts scheduled events into the chosen ROS2 command message;
- a controller adapter invokes or communicates with the interpolation core;
- telemetry topics expose targets, results, states, faults, and timing;
- rosbag2 may capture integration evidence;
- DDS QoS, executor, callback group, serialization, and transport behavior receive their own property catalog.

ROS2 nodes can contain timers and subscriptions at different rates, and callback groups control concurrency in multi-threaded executors. That does not automatically provide a hard 500 Hz guarantee. See [ROS2 executors](https://docs.ros.org/en/rolling/Concepts/Intermediate/About-Executors.html) and [callback groups](https://docs.ros.org/en/rolling/How-To-Guides/Using-callback-groups.html).

The existing process-local lock-free rings cannot be shared directly across separate node processes. Inter-process communication requires DDS, an explicitly configured shared-memory transport, or another defined IPC contract. The core ring ownership assumptions must remain visible at the adapter boundary.

## 18. Formal-analysis escalation path

The intelligent test system can approach formal safety analysis by identifying high-value claims, producing counterexamples, and feeding bounded tools. The LLM itself is not the prover.

### 18.1 State and lifecycle

Model the interpolator and shutdown state transitions in TLA+, PlusCal, or an equivalent finite-state tool. Check terminal fault, first-fault latching, allowed transitions, producer completion, log draining, and absence of shutdown deadlock under explicit fairness assumptions.

### 18.2 Ring-buffer protocol

Use a reduced-capacity and reduced-counter model for exhaustive occupancy and wrap exploration. Combine model checking with ThreadSanitizer on a supported platform and targeted stress hooks. The model must include the exact SPSC ownership contract; proof under SPSC does not cover accidental multiple producers or consumers.

### 18.3 Numerical trajectory properties

Use high-precision reference arithmetic, interval methods, SMT where practical, and bounded C++ verification for coefficient arithmetic and range checks. Separate mathematical proof of an ideal quintic from floating-point implementation error and from the correctness of root isolation.

### 18.4 C++ bounded verification and sanitizers

Add Linux/Clang builds for AddressSanitizer, UndefinedBehaviorSanitizer, and ThreadSanitizer where supported. Consider CBMC or another bounded model checker for small fixed arrays, timestamp arithmetic, and reduced ring configurations. Every result records tool version, unwind bounds, environmental assumptions, and any unsupported operation.

Formal artifacts become entries in the property catalog with `oracle_kind: formal`. They do not replace runtime tests of compiler, operating system, integration, or hardware behavior.

## 19. Campaign stopping and convergence

The graph never stops because a model reports confidence that the implementation is foolproof. It stops for a recorded operational or evidentiary reason.

Valid stop reasons include:

- wall-time, scenario, token, storage, or human-attention budget exhausted;
- all targeted finite boundary combinations explored;
- no novel mechanism across a configured number of independent batches;
- coverage plateau below a minimum information-gain threshold;
- seeded-defect recall and mutation score targets reached;
- blocked by an explicit human specification decision;
- infrastructure or oracle failure makes further results unreliable;
- campaign canceled by the operator.

A plateau is not proof. The report states the tested domain, remaining uncovered properties, remaining hypotheses, and the next experiment most likely to add information.

## 20. Implementation sequence and review gates

Each phase should end with human review, passing tests, and a commit before the next phase begins.

### Phase 0 - Freeze contracts

- Commit this specification, diagrams, and schemas.
- Create the first property catalog from Section 11.
- Record the C++ baseline and ten existing test executables.
- Add schema-validation tests and example validation.
- Record the provider-neutral model invocation, typed decision, cache provenance, and domain-adapter decisions without installing those optional providers.

**Gate:** The human agrees that property wording and evidence levels match the intended toy system.

### Phase 1 - File ingestion and command-line execution

- Implement `ScenarioFileReader`.
- Implement `ScenarioRunner` for virtual time.
- Generalize artifact writing for virtual runs.
- Add negative parser, timestamp-preservation, and write-once tests.

**Gate:** The example and generated boundary scenarios run with one command and produce complete immutable artifacts.

### Phase 2 - Mechanical oracle engine

- Implement initial ingress, state, trajectory, shutdown, and reporting predicates.
- Add explicit `insufficient_evidence` and `oracle_error` handling.
- Cross-check selected values with an independent Python reference.

**Gate:** Oracles detect hand-constructed violations and never mark missing evidence as pass.

### Phase 3 - Deterministic Python campaign runner

- Add family expansion, seed management, parallel workers, content hashes, reduction, and coverage aggregation.
- Run without LangGraph or any LLM first.

**Gate:** A fixed manifest reproduces identical virtual campaign results.

### Phase 3A - Generality checkpoint

- Separate the reusable campaign, artifact, finding, and reporting kernel from the Teleoperation Command Interpolator domain package.
- Add one small, materially different second system under test through schemas, an executable adapter, properties, and oracles.
- Record how much core code changed and which proposed abstractions failed.
- Revise the boundary before adding expensive model orchestration.

**Gate:** The second domain reuses the kernel without changing campaign semantics or requiring broad core redesign. If it does not, ATS remains an explicitly domain-specific prototype until the boundary is corrected.

### Phase 4 - LangGraph orchestration

- Implement durable nodes, SQLite checkpointing, retry policy, budgeting, interruption, and report-data assembly.
- Keep scenario families handwritten initially.
- Adopt LangGraph only if restart, interruption, replay, or durable-state requirements exceed the simpler deterministic runner.

**Gate:** A campaign can stop, restart, pause for human input, and resume without duplicated artifacts or changed seeds.

### Phase 5 - Local model and typed decision evaluation

- Implement typed family proposal and critic modules against Ollama.
- Apply schema and security validation.
- Compare model-designed families with random and handwritten baselines.
- Evaluate one provider-neutral typed decision use case against heuristics and structured generative output on held-out labeled examples.

**Gate:** Model use increases held-out seeded-defect discovery or coverage per unit cost without unacceptable false positives.

### Phase 6 - DSPy optimization

- Build the mechanism-separated training and evaluation corpus.
- Define composite metrics and hard safety failures.
- Optimize one module at a time and freeze promoted versions.

**Gate:** Promoted modules improve held-out metrics and retain reproducibility.

### Phase 7 - Real-time, mutation, and formal extensions

- Add selective repeated real-thread replay.
- Add disposable mutation worktrees.
- Add sanitizer builds and one bounded formal model.

**Gate:** Reports distinguish deterministic, statistical, mutation, and formal evidence correctly.

<div class="page-break"></div>

### Phase 8 - Reporting and optional integrations

- Generate charts, LaTeX, HTML, and PDF.
- Add a review dashboard or mobile notification path if useful.
- Add ROS2 integration tests only after the core evidence pipeline is stable.

**Gate:** A third party can reproduce a finding from the report and artifact package without model access.

### Phase 9 - Optional semantic-cache study

- Pin exact revisions of ATS, both systems under test, the embedding model, and Jags Ramnarayan's GatedSemanticCache.
- Run identical workloads with no cache, exact cache, and gated semantic cache.
- Measure unsafe reuse, valid paraphrase recall, missed seeded defects, false findings, reproduction, latency, tokens, model calls, storage, and human-review burden.
- Keep cache stores isolated and preserve complete decision traces.

**Gate:** Semantic caching is promoted only if it reduces measured cost or latency without weakening defect recall, evidence integrity, reproducibility, or security scope.

## 21. Acceptance criteria for version 1.0

Version 1.0 of the testing system is acceptable when:

1. all schemas and examples validate;
2. the property catalog has reviewed wording, assumptions, and oracle ownership;
3. virtual scenarios execute from files and produce immutable artifacts;
4. at least twenty high-value properties have mechanical oracles;
5. deterministic replay reproduces every virtual finding;
6. real-time findings report repetition statistics;
7. known seeded defects are detected above the agreed recall threshold;
8. model-designed scenarios outperform or complement random and boundary baselines on held-out mechanisms;
9. missing evidence and oracle errors cannot pass silently;
10. source and model provenance is complete;
11. a campaign can pause and resume through a human decision;
12. the report contains generated charts, explicit limitations, and one-command reproductions;
13. the human-review burden remains within its configured budget;
14. no discovery node has permission to edit the canonical system-under-test branch;
15. the entire testing platform has its own unit, integration, schema, security, and regression tests.
16. the complete deterministic path runs with models, LangGraph, DSPy, typed decision providers, semantic caching, and development-agent systems disabled;
17. a second, materially different system under test uses the common kernel through a reviewed domain adapter;
18. every enabled intelligent or caching component has demonstrated improvement against a recorded simpler baseline.

## 22. Risks and open design questions

| Question or risk | Why it matters | Planned resolution |
|---|---|---|
| Oracle duplicates implementation logic | Both may share the same defect | Prefer independent formulations, metamorphic relations, high precision, and mutation tests |
| Model generates plausible but repetitive families | Token use rises without information | Novelty and coverage gating, deterministic family fingerprints |
| Test system overfits seeded defects | Reported performance will not generalize | Hold out mechanisms, not just scenario rows; add new blind seeds periodically |
| Real-time evidence is platform-sensitive | Reproduction may vary by scheduler | Record environment and repetitions; separate timing observation from hard guarantee |
| Property wording is incomplete | Correct behavior may be mislabeled | Route ambiguity to human; version catalog rather than silently reinterpret |
| Artifact volume becomes excessive | Storage and review become bottlenecks | Size budgets, summarized datasets, retention rules, preserve all confirmed evidence |
| Local model quality is insufficient | Creative probes may stagnate | Measure against baselines and escalate only high-value tasks |
| Subscription or free provider access changes | Continuous operation could stop | Provider adapters, local-first baseline, explicit budgets |
| LLM or retrieved source attempts prompt injection | Could broaden permissions or corrupt evidence | Typed tools, read-only source, untrusted-content rule, worker sandbox |
| Fix proposals contaminate discovery | Campaign comparison becomes invalid | Pin commit; separate discovery, regression, repair, and re-evaluation phases |
| Physical state is absent | Target-space safety is not plant safety | Maintain non-certification boundary; later add plant model or hardware-in-loop project |
| Optional technologies become an experimental mashup | Complexity and integration work obscure the assurance objective | Keep a deterministic kernel, provider interfaces, phase gates, and removal tests for every optional component |
| Decision-model probabilities are miscalibrated | Confident misclassification may suppress escalation | Held-out calibration, abstention, false-negative budgets, versioned providers, deterministic fallback |
| Semantic cache reuses a near-duplicate with a load-bearing difference | A fast wrong answer can hide a failure | Default to no cache, namespace by complete evidence identity, structured veto gates, separate cache study |
| Parallel coding agents overwhelm human review | Throughput rises while coherence and trust fall | Small non-overlapping tasks, reference implementation, isolated branches, CI, central integration queue |

Open decisions for implementation review include the initial JSON library for C++, exact CLI exit-code taxonomy, coverage instrumentation, mutation framework, second reference system, typed-decision schema, local model and calibration benchmark, cache invocation namespace, SQLite schema, OpenHands pilot task, chart style, and whether LaTeX or browser printing is the primary PDF path.

## 23. References and maintained artifacts

### 23.1 System-under-test sources

- [Teleoperation Command Interpolator v1.0.0 design record](https://github.com/mstracha/teleoperation-command-interpolator/blob/v1.0.0/docs/design/TeleoperationCommandInterpolatorDesign.md), authoritative system-under-test design record.
- [`VirtualTimeHarness.hpp`](https://github.com/mstracha/teleoperation-command-interpolator/blob/v1.0.0/include/teleoperation/VirtualTimeHarness.hpp), deterministic event-loop interface.
- [`RealTimeHarness.hpp`](https://github.com/mstracha/teleoperation-command-interpolator/blob/v1.0.0/include/teleoperation/RealTimeHarness.hpp), process-local three-thread interface.
- [`TelemetrySamples.hpp`](https://github.com/mstracha/teleoperation-command-interpolator/blob/v1.0.0/include/teleoperation/TelemetrySamples.hpp), input and control evidence records.
- [`RunReportWriter.hpp`](https://github.com/mstracha/teleoperation-command-interpolator/blob/v1.0.0/include/teleoperation/RunReportWriter.hpp), current immutable real-time report contract.
- [`InterpolatorConfiguration.hpp`](https://github.com/mstracha/teleoperation-command-interpolator/blob/v1.0.0/include/teleoperation/InterpolatorConfiguration.hpp), toy timing policy.
- [`JointLimits.hpp`](https://github.com/mstracha/teleoperation-command-interpolator/blob/v1.0.0/include/teleoperation/JointLimits.hpp), fictional six-joint limits.

### 23.2 External primary documentation

- [LangGraph persistence](https://docs.langchain.com/oss/python/langgraph/persistence)
- [LangGraph interrupts](https://docs.langchain.com/oss/python/langgraph/interrupts)
- [DSPy modules](https://github.com/stanfordnlp/dspy/blob/main/docs/docs/learn/programming/modules.md)
- [Jev typed decision API](https://github.com/jev-ai/jev-api)
- [Laya local decision model](https://github.com/NandhaKishorM/laya)
- [GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache)
- [OpenHands Agent Canvas](https://github.com/OpenHands/OpenHands)
- [OpenHands Software Agent SDK](https://github.com/OpenHands/software-agent-sdk)
- [NVIDIA DGX Spark system overview](https://docs.nvidia.com/dgx/dgx-spark/system-overview.html)
- [ROS2 executors](https://docs.ros.org/en/rolling/Concepts/Intermediate/About-Executors.html)
- [ROS2 callback groups](https://docs.ros.org/en/rolling/How-To-Guides/Using-callback-groups.html)
- [Codex authentication](https://learn.chatgpt.com/docs/auth)
- [Codex SDK](https://learn.chatgpt.com/docs/codex-sdk)
- [OpenClaw getting started](https://docs.openclaw.ai/start/getting-started)

### 23.3 Maintenance rule

Material changes to a property, schema, oracle, graph transition, report metric, model program, or safety boundary require a version change and an explanation of how historical campaigns should be interpreted. Generated HTML, PDF, and SVG files shall be rebuilt after canonical Markdown, Mermaid, schema, or example changes.

The document and its machine-readable companions are inputs to the testing system. Their versions and hashes belong in every campaign manifest.
