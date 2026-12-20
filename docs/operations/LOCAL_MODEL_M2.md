# Local Model M2 Operations

## Boundary

This runbook covers the three model-assistance source modules that implement the measured
non-optimized local baseline:

- `adversarial_testing.model.local_provider` — one bounded HTTP attempt against an
  explicitly injected OpenAI-compatible endpoint;
- `adversarial_testing.model.programs` — the versioned handwritten scenario designer and
  independent critic;
- `adversarial_testing.orchestration.model_nodes` — the durable bridge from those programs onto
  the frozen TASK-008 node protocols.

The contract they implement is `docs/contracts/model-assistance-v1.md`. That document,
`model/contracts.py`, `model/fake_provider.py`, `orchestration/graph.py`, and
`orchestration/state.py` are frozen for this task: the bridge adds no graph node, no state field,
and no new disposition to the graph itself.

This is a baseline, not an optimization. It exists so a later DSPy comparison has an honest
handwritten control. It makes no quality, safety, or compatibility claim about any live model, and
it is not a Token Lab, cloud, or other external provider integration.

## Injecting an endpoint

Every value is supplied by the operator at runtime. Nothing is read from the process environment,
a dotfile, a well-known config path, or a default registry, and no value is cached between
attempts.

```python
from adversarial_testing.model.local_provider import LocalProviderAdapter, LocalProviderConfig

config = LocalProviderConfig(
    provider_profile="local-strata",
    model_identity="local-model",
    scheme="http",
    host="127.0.0.1",
    port=8080,
    path="/v1/chat/completions",
    credential=operator_supplied_credential,
    timeout_seconds=30.0,
)
adapter = LocalProviderAdapter(config)
```

Endpoint rules, enforced before a socket is opened:

- the scheme is `http` or `https`;
- the host must resolve only to loopback or RFC 1918 / RFC 4193 private space, unless it is
  named in the operator's own bounded `approved_hosts` tuple;
- the path is a bounded absolute path with no traversal;
- the credential is a bounded single-line string; the timeout is finite and at most 120 seconds.

A rejected configuration produces the closed code `unsafe_endpoint` (or
`unsafe_configuration` / `unsafe_scope` for the corresponding class of problem). It never raises
a value-bearing exception, because an exception message is a channel for the credential and the
endpoint. `repr()` renders `credential='[redacted]'`, and `configuration_digest` is a stable
identity computed without the credential.

## One attempt, no retry

`LocalProviderAdapter.invoke` performs exactly one request and returns a typed
`ModelInvocationRecord` plus, on success, bounded transport content. There is no retry, no
backoff, no fallback endpoint, and no cache. A `429` or `5xx` collapses to `http_error` the same
way a `401` does; the difference in status is not retained, so nothing here can be driven into an
unbudgeted retry loop by a hostile or failing endpoint. Response redirects are not followed.

Response content is capped (`MAX_RESPONSE_BYTES`), the prompt is capped
(`MAX_PROMPT_BYTES`), and completion tokens are capped. Oversize in either direction is a closed
code, not a truncation.

## Advisory-only operations

Two operations exist: propose a scenario, critique a finding. Both are single-shot and both return
only TASK-007 typed advisory records — `ScenarioProposal` and `FindingCritique` — with canonical
provenance (`ats-scenario-designer-v1` / `ats-independent-critic-v1` plus a content digest) and a
deterministic request identity derived from the node identifier.

Model output is untrusted data. The admission path rejects, with a closed value-free code:

| Rejection | Code |
| --- | --- |
| tool call in the request or the reply | `tool_call_emitted`, `tool_call_requested` |
| authority or approval claim | `authority_claim` |
| privacy or security-scope broadening member | `unsafe_scope` |
| unknown or missing member | `unknown_member` |
| duplicate JSON member | `duplicate_member` |
| malformed JSON or envelope | `malformed_json`, `malformed_envelope` |
| missing evidence for a critique | `missing_evidence` |
| non-canonical provenance | `unsafe_provenance` |
| oversize output | `oversized_output`, `response_too_large` |

The model may propose and critique. It cannot execute a case, classify an oracle result, mutate a
finding, select a tool or executor, broaden a local-only privacy scope, run TCI, use DSPy, or
cache. Those capabilities are absent from the modules, not merely unused: neither module imports
the campaign kernel, adapters, evidence store, or evaluation code, and the graph never routes a
model result into an authority path. `tests/regression/test_model_free_isolation.py` still passes,
so no new runtime dependency escaped this boundary.

## Durable orchestration bridge

`ModelProposalNode` satisfies the frozen `ProposalNode` protocol
(`node_id`, `input_digest`, `security_scope` → `ProposalNodeResult`) and can be injected into
`AdversarialCampaignGraph` unchanged. `ModelCritiqueNode` mirrors that shape with its own closed
`CritiqueDisposition` and returns a digest or a stable code, never a critique object.

Because the frozen protocol carries digests only, the bounded program input arrives as an
operator-supplied mapping keyed by the run's input digest. A missing entry settles as
`malformed_output` with `proposal_request_missing`; the bridge never invents a prompt.

`InvocationJournal` is the durability record. It is one canonical JSON document per run beneath a
configured root, written as an atomic replacement, with the run identifier validated before path
construction, symlinked paths refused, duplicate members and non-canonical bytes rejected, and the
document size capped. Loading recomputes the canonical bytes, so a tampered journal fails closed
rather than being trusted. No pickle or import hook participates in deserialization.

Ordering is what makes a completed call unrepeated:

1. `begin(node_id, kind)` durably writes a `started` receipt and charges one invocation *before*
   the model is contacted;
2. exactly one attempt is made;
3. `settle(...)` rewrites that receipt once, with the terminal disposition, the charged token and
   elapsed accounting, and either the output digest or the stable error code.

Journal usage is derived from the entries and only ever grows, so a restart cannot erase budget
use. Budget ceilings gate admission; an overshoot is retained rather than refused, because
refusing to persist an overshoot is how a budget gets erased.

Distinct outcomes stay distinct — none is coerced into another:

| Situation | Journal disposition | Typical code |
| --- | --- | --- |
| accepted advisory record | `completed` | — |
| transport, auth, HTTP, DNS, timeout | `provider_failed` | `transport_error`, `http_error`, `timeout`, `dns_failure` |
| rejected model content | `malformed_output` | `malformed_json`, `unknown_member`, `oversized_output` |
| operator cancellation | `cancelled` | `cancelled` |
| declared budget spent | `budget_exhausted` | `model_call_budget_exhausted`, `input_token_budget_exhausted`, `output_token_budget_exhausted`, `elapsed_budget_exhausted` |
| reconciled ambiguous attempt | `interrupted` | `interrupted` |

A retained `started` receipt is ambiguous: the request may or may not have reached the endpoint.
The bridge raises `DurableInvocationInterrupted` instead of re-issuing it, exactly matching the
TASK-008 rule that restart marks an ambiguous receipt `interrupted` and does not repeat the call.
An operator reconciles that node explicitly; once it is recorded as `interrupted` it replays as a
provider failure carrying the `interrupted` code. Failed, cancelled, malformed, exhausted, and
interrupted receipts are replayed as-is on restart, so a restart costs zero additional attempts.

## Operating procedure

1. Confirm the endpoint is local or explicitly approved, and that the credential is supplied
   per-run rather than exported into the environment.
2. Construct the adapter, program, and journal, and pass the node into the graph.
3. Run. On `budget_exhausted`, raise a budget only by starting a new run — never by editing a
   journal, which is rejected as tampering.
4. On `DurableInvocationInterrupted`, inspect the journal entry, reconcile the node outside the
   graph, and record the reconciliation as evidence.
5. Treat every `completed` proposal and critique as advisory input to human review. Acceptance of
   a finding remains a human act.

## Verification

From the locked Python 3.12 environment with `PYTHONPATH=src`:

```text
python -m pytest tests/model tests/orchestration/test_model_nodes.py -q -p no:cacheprovider
python -m pytest tests -q -p no:cacheprovider
python -m ruff check .
python -m mypy src/adversarial_testing
```

No test contacts a live model. Provider behavior is exercised against fake in-process HTTP servers
bound to loopback, which cover success, authentication failure, timeout, disconnect, malformed
JSON, schema rejection, cancellation, and bounded `429` / `5xx` disposition without unbudgeted
retry. Restart behavior is exercised by reopening the same journal directory, which is what a
process restart does.

Review `tests/regression/test_model_free_isolation.py` whenever a new runtime dependency is added.
