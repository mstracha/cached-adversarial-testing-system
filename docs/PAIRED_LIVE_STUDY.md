# Paired Live Study Contract

TASK-005 revision 6 freezes the contract consumed by the later three-arm execution
engine. It does not execute a provider, construct a cache, or emit comparative results.

## Sealed design

- The complete corpus digest and all 31 held-out record IDs and content digests are
  bound into canonical plan bytes.
- Each held-out record is measured once per arm in each of three repetitions: 279
  logical trials. Arm position rotates across repetitions while workload order remains
  fixed.
- Every arm/repetition receives a distinct fresh-store identity. Retries are disabled.
- A call is bounded to 300 seconds and 512 output tokens; the study is bounded to six
  hours.
- Warm-up input is result-independent, excluded from measured membership, and bound by
  a separate digest.

## Authority boundary

The renderer accepts an `InvocationEnvelope`, not a `CorpusRecord`, and exposes only the
public scenario text. Expected labels, pair membership, trap family, repeat role, and
reuse expectation cannot enter its typed input boundary.

The response is a closed JSON object containing a boolean defect report, a bounded
confidence value, and a closed rationale code. A deterministic scorer compares only the
parsed boolean with the frozen held-out label. The model is not an oracle, judge,
finding-acceptance authority, safety classifier, or cache-promotion authority.

## Runtime injection

The committed configuration names the local-loopback Strata model and the calibrated
0.86/0.80 policy. It contains no endpoint, credential, host path, or cloud provider and
has `execution_ready` set to `false`.

Before execution, the host must inject:

- provider implementation, model artifact, quantization, context, generation, and
  output-schema identities;
- local embedding implementation, artifact, preprocessing, and dimensional identities.

Every identity component is content-bound. Provider transport is local loopback only;
embedding transport is local process or local loopback. AMD Token Lab and other cloud
identities are rejected.

Injected failures produce fixed diagnostic codes. Exception text and malformed provider
bodies are not retained. Package code creates no provider, embedding backend, endpoint,
network connection, subprocess, filesystem store, cache client, ATS target, or TCI
target.
