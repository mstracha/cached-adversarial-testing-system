"""Bounded OpenAI-compatible adapter for explicitly injected local/private endpoints.

The adapter issues exactly one HTTP request per attempt. It never discovers configuration from
the ambient environment, never retries, never caches, and never retains a credential beyond the
single request it authenticates. Every failure collapses onto a closed, value-free
:class:`ProviderErrorCode`: response bodies, provider error text, absolute local paths, and
credentials never escape this module.

Only two operations exist -- propose a scenario and critique a finding. Neither can execute a
case, classify an oracle result, mutate a finding, select a tool or executor, broaden a security
scope, or contact a host outside the loopback or RFC 1918 / RFC 4193 private address space.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final, Protocol, runtime_checkable

from adversarial_testing.campaign.models import canonical_digest, require_identifier
from adversarial_testing.model.contracts import (
    MODEL_CONTRACT_VERSION,
    CachePolicy,
    InvocationStatus,
    ModelInvocationRecord,
    SecurityScope,
)

__all__ = [
    "CRITIQUE_SCHEMA_NAME",
    "MAX_COMPLETION_TOKENS",
    "MAX_PROMPT_BYTES",
    "MAX_RESPONSE_BYTES",
    "MAX_TIMEOUT_SECONDS",
    "PROGRAM_VERSION",
    "PROPOSAL_SCHEMA_NAME",
    "LocalProviderAdapter",
    "LocalProviderConfig",
    "ProviderAdapter",
    "ProviderErrorCode",
    "ProviderOutcome",
    "ProviderTransport",
]

PROGRAM_VERSION: Final[str] = "ats-local-provider-v1"
PROPOSAL_SCHEMA_NAME: Final[str] = "ats-scenario-proposal-v1"
CRITIQUE_SCHEMA_NAME: Final[str] = "ats-finding-critique-v1"

MAX_PROMPT_BYTES: Final[int] = 64 * 1024
MAX_RESPONSE_BYTES: Final[int] = 256 * 1024
MAX_TIMEOUT_SECONDS: Final[float] = 120.0
MAX_COMPLETION_TOKENS: Final[int] = 4096
MAX_MODEL_IDENTITY_CHARS: Final[int] = 128
MAX_CREDENTIAL_CHARS: Final[int] = 4096
MAX_RESOLVED_ADDRESSES: Final[int] = 16
MAX_APPROVED_HOSTS: Final[int] = 16

LOCAL_HOST_IDENTIFIERS: Final[frozenset[str]] = frozenset(
    {"localhost", "ip6-localhost", "ip6-loopback", "local", "local-only"}
)
_PRIVATE_NETWORKS: Final[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_LINK_LOCAL_METADATA: Final[ipaddress.IPv4Address] = ipaddress.IPv4Address("169.254.169.254")
_PATH_PATTERN: Final[str] = r"/(?!.*\.\.)[A-Za-z0-9._/-]{0,127}"
_FORBIDDEN_VALUE_CHARACTERS: Final[str] = "\r\n\0"


class ProviderErrorCode(str, Enum):
    """The closed set of provider failure codes. Values are stable and carry no content."""

    UNSAFE_CONFIGURATION = "unsafe_configuration"
    UNSAFE_SCOPE = "unsafe_scope"
    UNSAFE_ENDPOINT = "unsafe_endpoint"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    DNS_FAILURE = "dns_failure"
    TRANSPORT_ERROR = "transport_error"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    HTTP_ERROR = "http_error"
    EMPTY_RESPONSE = "empty_response"
    RESPONSE_TOO_LARGE = "response_too_large"
    MALFORMED_JSON = "malformed_json"
    MALFORMED_ENVELOPE = "malformed_envelope"
    TOOL_CALL_REQUESTED = "tool_call_requested"


class ProviderOutcome(str, Enum):
    """The closed dispositions of exactly one provider attempt."""

    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class ProviderTransport:
    """The bounded completion content of one accepted response.

    It is untrusted data: the programs module is the only consumer that may attempt to admit it,
    and it is never written to an artifact, log, or record by this module.
    """

    content: str
    prompt_tokens: int
    completion_tokens: int
    finish_reason: str
    model_identity: str

    def __post_init__(self) -> None:
        if not isinstance(self.content, str) or not self.content:
            raise ValueError("content must be a non-empty string")
        if len(self.content.encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise ValueError("content exceeds the response byte budget")
        for label in ("prompt_tokens", "completion_tokens"):
            value = getattr(self, label)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{label} must be a non-negative integer")
        if not isinstance(self.finish_reason, str) or len(self.finish_reason) > 64:
            raise ValueError("finish_reason is not a bounded string")
        if not isinstance(self.model_identity, str) or not self.model_identity:
            raise ValueError("model_identity must be a non-empty string")


@runtime_checkable
class ProviderAdapter(Protocol):
    """Structural boundary implemented by live and cache-aware provider adapters."""

    @property
    def provider_profile(self) -> str: ...

    @property
    def model_identity(self) -> str: ...

    def invoke(
        self,
        *,
        operation: str,
        node_id: str,
        instructions: str,
        context: str,
        seed: int | None = None,
        max_output_tokens: int = MAX_COMPLETION_TOKENS,
    ) -> tuple[
        ModelInvocationRecord,
        ProviderOutcome,
        ProviderErrorCode | None,
        ProviderTransport | None,
    ]: ...


@dataclass(frozen=True, slots=True)
class LocalProviderConfig:
    """An explicitly injected endpoint, credential, and model identity.

    No field falls back to the process environment: an operator supplies every value at runtime.
    The credential authenticates exactly one request and is never included in a digest, record,
    exception, or repr-derived value produced by this package.
    """

    provider_profile: str
    model_identity: str
    scheme: str
    host: str
    port: int
    path: str
    credential: str
    timeout_seconds: float
    security_scope: SecurityScope = SecurityScope.LOCAL_ONLY
    approved_hosts: tuple[str, ...] = ()
    address_resolver: Callable[[str], tuple[str, ...]] | None = None

    def __post_init__(self) -> None:
        require_identifier(self.provider_profile, "provider_profile")
        require_identifier(self.model_identity, "model_identity")
        if len(self.model_identity) > MAX_MODEL_IDENTITY_CHARS:
            raise ValueError("model_identity is too long")
        if self.scheme not in ("http", "https"):
            raise ValueError("scheme must be http or https")
        if not isinstance(self.host, str) or not self.host:
            raise ValueError("host must be a non-empty string")
        if any(char in self.host for char in _FORBIDDEN_VALUE_CHARACTERS):
            raise ValueError("host contains forbidden characters")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("port must be between 1 and 65535")
        if not isinstance(self.path, str) or re.fullmatch(_PATH_PATTERN, self.path) is None:
            raise ValueError("path must be a bounded absolute path")
        if not isinstance(self.credential, str) or not self.credential:
            raise ValueError("credential must be a non-empty string")
        if len(self.credential) > MAX_CREDENTIAL_CHARS:
            raise ValueError("credential is too long")
        if any(char in self.credential for char in _FORBIDDEN_VALUE_CHARACTERS):
            raise ValueError("credential contains forbidden characters")
        timeout = self.timeout_seconds
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(float(timeout))
            or not 0 < float(timeout) <= MAX_TIMEOUT_SECONDS
        ):
            raise ValueError("timeout_seconds must be within (0, 120]")
        if not isinstance(self.security_scope, SecurityScope):
            raise TypeError("security_scope must be a SecurityScope")
        if not isinstance(self.approved_hosts, tuple) or len(self.approved_hosts) > MAX_APPROVED_HOSTS:
            raise ValueError("approved_hosts must be a bounded tuple")
        if any(not isinstance(host, str) or not host for host in self.approved_hosts):
            raise ValueError("approved_hosts entries must be non-empty strings")
        if self.address_resolver is not None and not callable(self.address_resolver):
            raise TypeError("address_resolver must be callable")

    def __repr__(self) -> str:
        return (
            f"LocalProviderConfig(provider_profile={self.provider_profile!r}, "
            f"model_identity={self.model_identity!r}, scheme={self.scheme!r}, "
            f"host={self.host!r}, port={self.port!r}, path={self.path!r}, "
            "credential='[redacted]', "
            f"timeout_seconds={self.timeout_seconds!r}, "
            f"security_scope={self.security_scope.value!r}, "
            f"approved_hosts={self.approved_hosts!r})"
        )

    @property
    def configuration_digest(self) -> str:
        """A stable, credential-free identity for this endpoint configuration."""
        return canonical_digest(
            {
                "provider_profile": self.provider_profile,
                "model_identity": self.model_identity,
                "scheme": self.scheme,
                "host": self.host.lower(),
                "port": self.port,
                "path": self.path,
                "timeout_ms": round(float(self.timeout_seconds) * 1000),
                "security_scope": self.security_scope.value,
                "approved_hosts": sorted(host.lower() for host in self.approved_hosts),
                "program_version": PROGRAM_VERSION,
            }
        )

    def redacted_endpoint(self) -> str:
        """Describe the endpoint without ever including the credential."""
        return f"{self.scheme}://{self.host.lower()}:{self.port}{self.path}"


class LocalProviderAdapter:
    """Issue one bounded chat-completion request to an approved local/private endpoint."""

    def __init__(self, config: LocalProviderConfig) -> None:
        if not isinstance(config, LocalProviderConfig):
            raise TypeError("config must be a LocalProviderConfig")
        self._config = config

    @property
    def config(self) -> LocalProviderConfig:
        return self._config

    @property
    def provider_profile(self) -> str:
        return self._config.provider_profile

    @property
    def model_identity(self) -> str:
        return self._config.model_identity

    @property
    def model_configuration_digest(self) -> str:
        return self._config.configuration_digest

    def invoke(
        self,
        *,
        operation: str,
        node_id: str,
        instructions: str,
        context: str,
        seed: int | None = None,
        max_output_tokens: int = MAX_COMPLETION_TOKENS,
    ) -> tuple[ModelInvocationRecord, ProviderOutcome, ProviderErrorCode | None, ProviderTransport | None]:
        """Perform exactly one attempt and return its typed record and bounded content.

        The returned record is always a valid :class:`ModelInvocationRecord`: a completion carries
        an output digest and no error code, every other disposition carries a closed error code and
        no digest. No transport exception escapes this method.
        """
        output_schema = _operation_schema(operation)
        require_identifier(node_id, "node_id")

        started = time.monotonic()
        error, transport, prompt_tokens, completion_tokens = self._complete(
            output_schema=output_schema,
            instructions=instructions,
            context=context,
            seed=seed,
            max_output_tokens=max_output_tokens,
        )
        # A completed attempt must consume elapsed budget even when a very fast
        # loopback call rounds below the clock's millisecond resolution.
        latency_ms = max(1, round((time.monotonic() - started) * 1000))

        if error is None and transport is not None:
            outcome = ProviderOutcome.COMPLETED
            status = InvocationStatus.COMPLETED
            output_digest: str | None = canonical_digest(
                {
                    "node_id": node_id,
                    "output_schema": output_schema,
                    "content_digest": canonical_digest(transport.content),
                }
            )
            error_code: str | None = None
        elif error is ProviderErrorCode.CANCELLED:
            outcome, status, output_digest, error_code = (
                ProviderOutcome.CANCELLED,
                InvocationStatus.CANCELLED,
                None,
                error.value,
            )
        else:
            assert error is not None
            outcome, status, output_digest, error_code = (
                ProviderOutcome.FAILED,
                InvocationStatus.PROVIDER_FAILURE,
                None,
                error.value,
            )

        record = ModelInvocationRecord(
            version=MODEL_CONTRACT_VERSION,
            invocation_id=f"inv-{node_id[:56]}",
            provider_profile=self._config.provider_profile,
            model_identity=self._config.model_identity,
            model_configuration_digest=self._config.configuration_digest,
            program_version=PROGRAM_VERSION,
            input_digest=canonical_digest(
                {
                    "node_id": node_id,
                    "output_schema": output_schema,
                    "instructions_digest": canonical_digest(instructions),
                    "context_digest": canonical_digest(context),
                    "seed": seed,
                    "max_output_tokens": max_output_tokens,
                }
            ),
            output_schema=output_schema,
            seed=seed,
            security_scope=self._config.security_scope,
            requested_cache_policy=CachePolicy.DISABLED,
            input_tokens=prompt_tokens,
            output_tokens=completion_tokens,
            latency_ms=latency_ms,
            status=status,
            output_digest=output_digest,
            error_code=error_code,
        )
        return record, outcome, error, transport

    def _complete(
        self,
        *,
        output_schema: str,
        instructions: str,
        context: str,
        seed: int | None,
        max_output_tokens: int,
    ) -> tuple[ProviderErrorCode | None, ProviderTransport | None, int, int]:
        config = self._config
        if config.security_scope is not SecurityScope.LOCAL_ONLY:
            return ProviderErrorCode.UNSAFE_SCOPE, None, 0, 0
        if not isinstance(instructions, str) or not isinstance(context, str):
            return ProviderErrorCode.UNSAFE_CONFIGURATION, None, 0, 0
        if (
            isinstance(max_output_tokens, bool)
            or not isinstance(max_output_tokens, int)
            or not 1 <= max_output_tokens <= MAX_COMPLETION_TOKENS
        ):
            return ProviderErrorCode.UNSAFE_CONFIGURATION, None, 0, 0
        connect_host, endpoint_error = self._validated_connect_host()
        if endpoint_error is not None or connect_host is None:
            return endpoint_error or ProviderErrorCode.UNSAFE_ENDPOINT, None, 0, 0
        body, build_error = self._request_body(
            instructions=instructions,
            context=context,
            seed=seed,
            max_output_tokens=max_output_tokens,
        )
        if build_error is not None or body is None:
            return build_error or ProviderErrorCode.UNSAFE_CONFIGURATION, None, 0, 0
        prompt_tokens = max(1, len(body) // 4)

        try:
            status, raw = self._exchange(body, connect_host)
        except TimeoutError:
            return ProviderErrorCode.TIMEOUT, None, prompt_tokens, 0
        except ssl.SSLError:
            return ProviderErrorCode.TRANSPORT_ERROR, None, prompt_tokens, 0
        except (ConnectionError, socket.gaierror, socket.herror, OSError):
            return ProviderErrorCode.TRANSPORT_ERROR, None, prompt_tokens, 0
        except BaseException:  # noqa: BLE001 - cancellation is data at this boundary
            return ProviderErrorCode.CANCELLED, None, prompt_tokens, 0

        if status is None or raw is None:
            return ProviderErrorCode.TRANSPORT_ERROR, None, prompt_tokens, 0
        if status == 408:
            return ProviderErrorCode.TIMEOUT, None, prompt_tokens, 0
        if status < 200 or status >= 300:
            return ProviderErrorCode.HTTP_ERROR, None, prompt_tokens, 0
        if not raw:
            return ProviderErrorCode.EMPTY_RESPONSE, None, prompt_tokens, 0
        if len(raw) > MAX_RESPONSE_BYTES:
            return ProviderErrorCode.RESPONSE_TOO_LARGE, None, prompt_tokens, 0
        return self._parse(raw, prompt_tokens)

    def _request_body(
        self,
        *,
        instructions: str,
        context: str,
        seed: int | None,
        max_output_tokens: int,
    ) -> tuple[bytes | None, ProviderErrorCode | None]:
        if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int) or seed < 0):
            return None, ProviderErrorCode.UNSAFE_CONFIGURATION
        payload: dict[str, Any] = {
            "model": self._config.model_identity,
            "messages": [
                {"role": "system", "content": instructions},
                {"role": "user", "content": context},
            ],
            "temperature": 0,
            "max_tokens": max_output_tokens,
            "n": 1,
            "stream": False,
        }
        if seed is not None:
            payload["seed"] = seed
        try:
            body = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            return None, ProviderErrorCode.UNSAFE_CONFIGURATION
        if len(body) > MAX_PROMPT_BYTES:
            return None, ProviderErrorCode.PAYLOAD_TOO_LARGE
        return body, None

    def _validated_connect_host(
        self,
    ) -> tuple[str | None, ProviderErrorCode | None]:
        """Resolve once, validate every answer, and pin the actual connection address."""
        host = self._config.host.lower().rstrip(".")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            try:
                literals = self._resolve(host)
            except BaseException:  # noqa: BLE001 - resolution failure is data at this boundary
                return None, ProviderErrorCode.DNS_FAILURE
            if not literals:
                return None, ProviderErrorCode.DNS_FAILURE
            validated: list[str] = []
            for literal in literals:
                try:
                    resolved = ipaddress.ip_address(literal)
                except ValueError:
                    return None, ProviderErrorCode.UNSAFE_ENDPOINT
                if not _is_permitted(resolved):
                    return None, ProviderErrorCode.UNSAFE_ENDPOINT
                validated.append(str(resolved))
            return min(validated), None
        if not _is_permitted(address):
            return None, ProviderErrorCode.UNSAFE_ENDPOINT
        return str(address), None

    def _resolve(self, host: str) -> tuple[str, ...]:
        resolver = self._config.address_resolver
        if resolver is not None:
            return tuple(str(literal) for literal in resolver(host))[:MAX_RESOLVED_ADDRESSES]
        infos = socket.getaddrinfo(host, self._config.port, type=socket.SOCK_STREAM)
        return tuple(sorted({str(info[4][0]) for info in infos}))[:MAX_RESOLVED_ADDRESSES]

    def _exchange(
        self, body: bytes, connect_host: str
    ) -> tuple[int | None, bytes | None]:
        config = self._config
        connection: http.client.HTTPConnection | None = None
        try:
            if config.scheme == "https":
                connection = http.client.HTTPSConnection(
                    connect_host,
                    config.port,
                    timeout=config.timeout_seconds,
                    context=ssl.create_default_context(),
                )
            else:
                connection = http.client.HTTPConnection(
                    connect_host, config.port, timeout=config.timeout_seconds
                )
            connection.request(
                "POST",
                config.path,
                body=body,
                headers={
                    "authorization": f"Bearer {config.credential}",
                    "content-type": "application/json",
                    "accept": "application/json",
                    "content-length": str(len(body)),
                    "host": f"{config.host}:{config.port}",
                },
            )
            response = connection.getresponse()
            return response.status, response.read(MAX_RESPONSE_BYTES + 1)
        finally:
            if connection is not None:
                connection.close()

    def _parse(
        self, raw: bytes, prompt_tokens: int
    ) -> tuple[ProviderErrorCode | None, ProviderTransport | None, int, int]:
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            return ProviderErrorCode.MALFORMED_JSON, None, prompt_tokens, 0
        if not isinstance(document, dict):
            return ProviderErrorCode.MALFORMED_ENVELOPE, None, prompt_tokens, 0
        choices = document.get("choices")
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            return ProviderErrorCode.MALFORMED_ENVELOPE, None, prompt_tokens, 0
        choice = choices[0]
        message = choice.get("message")
        finish_reason = choice.get("finish_reason")
        if not isinstance(message, dict) or not isinstance(finish_reason, str):
            return ProviderErrorCode.MALFORMED_ENVELOPE, None, prompt_tokens, 0
        if message.get("role") != "assistant":
            return ProviderErrorCode.MALFORMED_ENVELOPE, None, prompt_tokens, 0
        if message.get("tool_calls") is not None or message.get("function_call") is not None:
            return ProviderErrorCode.TOOL_CALL_REQUESTED, None, prompt_tokens, 0
        content = message.get("content")
        if not isinstance(content, str) or not content:
            return ProviderErrorCode.MALFORMED_ENVELOPE, None, prompt_tokens, 0
        if len(content.encode("utf-8")) > MAX_RESPONSE_BYTES:
            return ProviderErrorCode.RESPONSE_TOO_LARGE, None, prompt_tokens, 0
        prompt_total, completion_tokens = _usage(document.get("usage"), prompt_tokens)
        reported_model = document.get("model")
        model_identity = (
            reported_model
            if isinstance(reported_model, str) and reported_model
            else self._config.model_identity
        )
        return (
            None,
            ProviderTransport(
                content=content,
                prompt_tokens=prompt_total,
                completion_tokens=completion_tokens,
                finish_reason=finish_reason,
                model_identity=model_identity,
            ),
            prompt_total,
            completion_tokens,
        )


def _operation_schema(operation: str) -> str:
    if operation == "propose_scenario":
        return PROPOSAL_SCHEMA_NAME
    if operation == "critique_finding":
        return CRITIQUE_SCHEMA_NAME
    raise ValueError("operation must be propose_scenario or critique_finding")


def _usage(usage: object, prompt_tokens: int) -> tuple[int, int]:
    if not isinstance(usage, dict):
        return prompt_tokens, 0
    prompt_value = usage.get("prompt_tokens")
    completion_value = usage.get("completion_tokens")
    prompt = prompt_value if _is_count(prompt_value) else prompt_tokens
    completion = completion_value if _is_count(completion_value) else 0
    assert isinstance(prompt, int)
    assert isinstance(completion, int)
    return prompt, completion


def _is_count(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 0


def _is_permitted(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if address == _LINK_LOCAL_METADATA:
        return False
    if address.is_loopback:
        return True
    return any(address in network for network in _PRIVATE_NETWORKS)
