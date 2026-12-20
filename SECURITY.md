# Security policy

## Reporting a vulnerability

Please report security-sensitive issues privately through GitHub Security
Advisories rather than opening a public issue. A private contact route is also
available through <https://www.mark-strachan.com>. Include the affected
revision, reproduction steps, expected impact, and any evidence artifacts that
can be shared safely.

Do not include API keys, model credentials, private source code, proprietary prompts, personal information, or unrestricted execution artifacts in a report.

## Security boundary

Cached ATS 1.0.0 retains the vanilla ATS authority boundary and adds optional,
disabled-by-default exact and gated semantic reuse for advisory model results.
Cache retrieval cannot execute a target, replace telemetry or a mechanical
oracle, mutate campaign state, establish evidence identity, classify safety,
accept a finding, or represent a human decision.

Cached ATS is not a general code-execution sandbox, vulnerability scanner,
network testing service, robot controller, or hardware safety system. Provider
and cache transports use only explicitly configured endpoints or injected
dependencies. A cache candidate is untrusted until provenance, scope, schema,
similarity, and critical-drift gates admit it. Uncertainty falls back to the
live provider or closes reuse; it never grants execution authority.
