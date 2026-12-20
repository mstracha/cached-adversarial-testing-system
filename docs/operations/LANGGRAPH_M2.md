# LangGraph M2 Operations

## Boundary

The `adversarial_testing.orchestration` package is the only LangGraph-enabled source boundary.
It coordinates two injected capabilities: a proposal node and a deterministic campaign node.
It cannot classify oracle evidence, accept findings, widen a security scope, choose an executor,
or invoke arbitrary tools. M1 remains usable without constructing an orchestration graph.

M2 v1 is local-only. Token Lab and other external providers are outside this contract.

## Durable state

`JsonCheckpointStore` writes one canonical JSON document per run beneath a configured root. The
run identifier is validated before path construction, writes are atomic replacements, duplicate
JSON members and non-canonical encodings are rejected, and checkpoint size is capped. Loading
constructs only the closed `OrchestrationState` value; pickle and executable object graphs are not
used.

Each injected call receives a deterministic node identifier. Before a proposal or campaign call,
the graph durably records the node as running and charges its budget. After a successful return it
stores only the bounded result digest. If the process disappears in between, restart changes the
ambiguous running receipt to `interrupted` and does not repeat the call. An operator must reconcile
that state explicitly outside this v1 adapter.

## Lifecycle

1. `start(...)` saves `created`, invokes the proposal node once, and stops at `awaiting_human`.
2. `resume(..., approved=False)` durably cancels without running the campaign.
3. `resume(..., approved=True)` invokes the campaign node once and records its result digest.
4. `restart(...)` returns terminal and human-interrupted states unchanged. It advances only clean
   pre-call states and never retries an ambiguous started receipt.
5. `cancel(...)` is durable and idempotent.

Cancellation, budget exhaustion, provider failure, malformed output, campaign failure, human
interruption, ambiguous interruption, and completion are distinct states. None is silently coerced
to success.

## Verification

From the locked Python 3.12 environment with `PYTHONPATH=src`:

```text
python -m pytest tests/orchestration -q -p no:cacheprovider
python -m pytest tests -q -p no:cacheprovider
python -m ruff check .
python -m mypy src/adversarial_testing
```

Review `tests/regression/test_model_free_isolation.py` whenever a new runtime dependency is added.
That regression preserves the M1 import prohibition and confines LangGraph to this package.
