# Gated Semantic Cache Adapter

`ats_cache_study.gated_adapter` is the offline, replaceable boundary around
[GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache) `0.1.0` at commit
`06a8dc22358ab3aef35dbe41af18f6dac1890477`. It does not import or construct the
upstream package. The caller injects a client exposing the pinned `SemanticCache.get`
and `SemanticCache.put` signatures. Construction fails unless both injected callables
match the pinned parameter names, kinds, required positions, and defaults.

## Scope mapping

The adapter derives a bounded upstream namespace from the canonical
`EnvelopeNamespace` digest. It supplies exactly two scope keys: the full namespace
digest and the closed security-scope token. Every namespace field is therefore
load-bearing, while raw prompts, credentials, host paths, evidence bodies, and
unrelated metadata never enter scope identity. Query text is a separate bounded public
study input.

Policy `never` bypasses the client. Exact lookup forces upstream semantic mode `never`;
the gated policy uses fixed semantic mode `always`, threshold `0.86`, low watermark
`0.80`, one judge call, and fail-closed behavior when no judge is configured. The
adapter never enables an environment-derived judge or reads ambient configuration.

## Candidate boundary

Retrieval returns immutable advisory receipts. The closed outcomes are bypass, miss,
exact candidate, semantic candidate, malformed result, adapter error, and timeout.
`VETO` remains reserved vocabulary but is never emitted by this adapter against the
pinned public API. A valid hit must contain a bounded canonical response and exact source
provenance for invocation, canonical identity, namespace, and security scope. Unknown
source labels, unknown trace members, missing provenance, cross-scope hits, non-finite
similarity, cyclic or oversized traces, contradictory trace fields, malformed payloads,
throwing result attributes, and client exceptions all become deterministic
non-reuse receipts. Exception text and the upstream trace body are not retained.

An exact candidate is accepted only when its source canonical digest equals the
requested identity. A semantic candidate must have a different canonical digest and is
available only under the requested `gated_semantic` policy. Exact-only lookup rejects
semantic surfaces as policy/source mismatches.

Pinned GatedSemanticCache `0.1.0` returns `None` both for an ordinary miss and when its
internal semantic gates or judge veto a candidate. The public `SemanticCache.get`
boundary exposes no trace for that `None`, so veto and miss cannot be distinguished
without fabricating evidence. The adapter therefore classifies every `None` as `MISS`.
M4 must retain this as a measured observability limitation and must not report veto
counts from this adapter as if they were observed upstream outcomes.

A candidate is not admitted merely because upstream returned it. The receipt cannot
execute a system, classify an oracle or safety property, establish evidence identity,
accept a finding, represent a human decision, or mutate ATS state.

## Explicit insertion

Insertion requires `validated=True` and a bounded canonical response object. The
adapter supplies a fixed one-hour TTL, insertion semantic mode `always`, closed
adapter-owned metadata, and namespace/scope mapping through `PutPolicy`. The
`JudgePolicy`, threshold, and low watermark apply only to retrieval; insertion does
not receive or invoke a judge policy. The stored
payload contains only the response and closed source provenance. A malformed entry
reference, client exception, timeout, or unvalidated response is fail-closed.

The adapter does not create a network client, embedding backend, SQLite database,
FAISS index, model call, or live answer. Automated tests use a deterministic fake
client and static compatibility checks for `CacheHit`, `CacheEntryRef`, `JudgePolicy`,
`PutPolicy`, `get`, and `put`.
