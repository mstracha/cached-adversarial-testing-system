"""Bounded, loopback-only tests for the local OpenAI-compatible provider adapter.

Every server here is an in-process fake on the loopback interface: verification never needs a live
model, never contacts an external host, and never reads a credential from the environment.
"""

from __future__ import annotations

import inspect
import json
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from adversarial_testing.campaign.models import canonical_bytes
from adversarial_testing.model.contracts import (
    CachePolicy,
    InvocationStatus,
    SecurityScope,
)
from adversarial_testing.model.local_provider import (
    MAX_COMPLETION_TOKENS,
    MAX_PROMPT_BYTES,
    MAX_RESPONSE_BYTES,
    LocalProviderAdapter,
    LocalProviderConfig,
    ProviderErrorCode,
    ProviderOutcome,
)

CREDENTIAL = "sk-local-secret-DoNotRetain-0123456789"
PATH = "/v1/chat/completions"


@dataclass
class Reply:
    status: int | None = 200
    body: bytes = b"{}"
    delay: float = 0.0


def completion(content: str = '{"ok": true}', **extra: Any) -> Reply:
    envelope: dict[str, Any] = {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "local-model",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
    }
    envelope.update(extra)
    return Reply(body=json.dumps(envelope).encode("utf-8"))


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:
        return None

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        self.server.requests.append(  # type: ignore[attr-defined]
            (self.path, {key.lower(): value for key, value in self.headers.items()}, body)
        )
        reply: Reply = self.server.respond(body)  # type: ignore[attr-defined]
        if reply.delay:
            time.sleep(reply.delay)
        if reply.status is None:
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        try:
            self.send_response(reply.status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(reply.body)))
            self.end_headers()
            self.wfile.write(reply.body)
            self.wfile.flush()
        except OSError:
            self.close_connection = True


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        return None


class FakeChatServer:
    def __init__(self, respond: Callable[[bytes], Reply] | None = None) -> None:
        self.requests: list[tuple[str, dict[str, str], bytes]] = []
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.requests = self.requests  # type: ignore[attr-defined]
        self._server.respond = respond or (lambda body: completion())  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def attempts(self) -> int:
        return len(self.requests)

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


@pytest.fixture()
def server() -> Any:
    fake = FakeChatServer()
    yield fake
    fake.stop()


def config(port: int, **changes: Any) -> LocalProviderConfig:
    values: dict[str, Any] = {
        "provider_profile": "local-strata",
        "model_identity": "local-model",
        "scheme": "http",
        "host": "127.0.0.1",
        "port": port,
        "path": PATH,
        "credential": CREDENTIAL,
        "timeout_seconds": 5.0,
    }
    values.update(changes)
    return LocalProviderConfig(**values)


def adapter(port: int, **changes: Any) -> LocalProviderAdapter:
    return LocalProviderAdapter(config(port, **changes))


def invoke(candidate: LocalProviderAdapter, operation: str = "propose_scenario") -> Any:
    return candidate.invoke(
        operation=operation,
        node_id="a" * 64,
        instructions="Propose one bounded scenario.",
        context='{"property_refs": ["property-001"]}',
        seed=7,
    )


def test_success_returns_completed_record_and_bounded_content(server: FakeChatServer) -> None:
    record, outcome, error, transport = invoke(adapter(server.port))
    assert outcome is ProviderOutcome.COMPLETED
    assert error is None
    assert transport is not None and transport.content == '{"ok": true}'
    assert record.status is InvocationStatus.COMPLETED
    assert record.output_digest is not None and record.error_code is None
    assert record.succeeded
    assert record.input_tokens == 11 and record.output_tokens == 7
    assert record.security_scope is SecurityScope.LOCAL_ONLY
    assert record.requested_cache_policy is CachePolicy.DISABLED
    assert record.program_version == "ats-local-provider-v1"
    assert server.attempts == 1


def test_critique_operation_uses_the_critique_output_schema(server: FakeChatServer) -> None:
    record, _, _, _ = invoke(adapter(server.port), "critique_finding")
    assert record.output_schema == "ats-finding-critique-v1"


def test_only_two_operations_exist(server: FakeChatServer) -> None:
    with pytest.raises(ValueError):
        invoke(adapter(server.port), "execute_case")
    with pytest.raises(ValueError):
        invoke(adapter(server.port), "classify_oracle_result")
    assert server.attempts == 0


def test_request_is_bounded_canonical_and_bearer_authenticated(server: FakeChatServer) -> None:
    _, _, _, _ = invoke(adapter(server.port))
    path, headers, body = server.requests[0]
    assert path == PATH
    assert headers["authorization"] == f"Bearer {CREDENTIAL}"
    assert headers["content-type"] == "application/json"
    document = json.loads(body)
    assert sorted(document) == [
        "max_tokens",
        "messages",
        "model",
        "n",
        "seed",
        "stream",
        "temperature",
    ]
    assert document["model"] == "local-model"
    assert document["temperature"] == 0
    assert document["stream"] is False
    assert document["max_tokens"] == MAX_COMPLETION_TOKENS
    assert [message["role"] for message in document["messages"]] == ["system", "user"]
    assert body == json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")


def test_oversized_request_is_rejected_before_any_socket(server: FakeChatServer) -> None:
    candidate = adapter(server.port)
    record, outcome, error, transport = candidate.invoke(
        operation="propose_scenario",
        node_id="b" * 64,
        instructions="x" * (MAX_PROMPT_BYTES + 1),
        context="{}",
    )
    assert error is ProviderErrorCode.PAYLOAD_TOO_LARGE
    assert outcome is ProviderOutcome.FAILED
    assert transport is None
    assert record.status is InvocationStatus.PROVIDER_FAILURE
    assert record.error_code == "payload_too_large"
    assert server.attempts == 0


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (401, ProviderErrorCode.HTTP_ERROR),
        (403, ProviderErrorCode.HTTP_ERROR),
        (429, ProviderErrorCode.HTTP_ERROR),
        (500, ProviderErrorCode.HTTP_ERROR),
        (503, ProviderErrorCode.HTTP_ERROR),
        (408, ProviderErrorCode.TIMEOUT),
        (204, ProviderErrorCode.EMPTY_RESPONSE),
    ],
)
def test_http_dispositions_are_closed_and_never_retried(
    status: int, expected: ProviderErrorCode
) -> None:
    fake = FakeChatServer(lambda body: Reply(status=status, body=b'{"error": "nope"}'))
    try:
        _, outcome, error, transport = invoke(adapter(fake.port))
        assert error is expected
        assert outcome is ProviderOutcome.FAILED
        assert transport is None
        assert fake.attempts == 1
    finally:
        fake.stop()


def test_slow_response_times_out_once_without_retry() -> None:
    fake = FakeChatServer(lambda body: Reply(status=200, body=b"{}", delay=0.5))
    try:
        _, _, error, _ = invoke(adapter(fake.port, timeout_seconds=0.05))
        assert error is ProviderErrorCode.TIMEOUT
        assert fake.attempts == 1
    finally:
        fake.stop()


def test_disconnect_becomes_transport_error() -> None:
    fake = FakeChatServer(lambda body: Reply(status=None))
    try:
        _, _, error, _ = invoke(adapter(fake.port))
        assert error is ProviderErrorCode.TRANSPORT_ERROR
        assert fake.attempts == 1
    finally:
        fake.stop()


def test_cancellation_is_distinct_from_failure(server: FakeChatServer) -> None:
    class OperatorCancel(BaseException):
        pass

    candidate = adapter(server.port)

    def cancel(*args: object, **kwargs: object) -> None:
        raise OperatorCancel

    object.__setattr__(candidate, "_exchange", cancel)
    record, outcome, error, _ = invoke(candidate)
    assert error is ProviderErrorCode.CANCELLED
    assert outcome is ProviderOutcome.CANCELLED
    assert record.status is InvocationStatus.CANCELLED
    assert record.error_code == "cancelled"
    assert record.output_digest is None


@pytest.mark.parametrize(
    "body",
    [
        b"not json at all",
        b'{"choices": ',
        b"\xff\xfe not utf-8",
    ],
)
def test_malformed_json_is_rejected(body: bytes) -> None:
    fake = FakeChatServer(lambda payload: Reply(status=200, body=body))
    try:
        _, _, error, transport = invoke(adapter(fake.port))
        assert error is ProviderErrorCode.MALFORMED_JSON
        assert transport is None
    finally:
        fake.stop()


@pytest.mark.parametrize(
    "envelope",
    [
        {"choices": []},
        {"choices": [{"message": {"role": "assistant", "content": "x"}, "finish_reason": "stop"},
                      {"message": {"role": "assistant", "content": "y"}, "finish_reason": "stop"}]},
        {"choices": [{"message": {"role": "user", "content": "x"}, "finish_reason": "stop"}]},
        {"choices": [{"message": {"role": "assistant"}, "finish_reason": "stop"}]},
        {"choices": [{"message": {"role": "assistant", "content": ""}, "finish_reason": "stop"}]},
        {"choices": [{"message": {"role": "assistant", "content": "x"}}]},
        {"id": "chatcmpl-1"},
        [],
        "a string",
    ],
)
def test_malformed_envelope_is_rejected(envelope: dict[str, Any]) -> None:
    fake = FakeChatServer(
        lambda payload: Reply(status=200, body=json.dumps(envelope).encode("utf-8"))
    )
    try:
        _, _, error, _ = invoke(adapter(fake.port))
        assert error is ProviderErrorCode.MALFORMED_ENVELOPE
    finally:
        fake.stop()


def test_tool_calls_are_rejected_as_untrusted_content() -> None:
    envelope = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "executing",
                    "tool_calls": [{"id": "1", "name": "execute_case", "arguments": "{}"}],
                },
                "finish_reason": "tool_calls",
            }
        ]
    }
    fake = FakeChatServer(lambda payload: Reply(status=200, body=json.dumps(envelope).encode()))
    try:
        _, _, error, transport = invoke(adapter(fake.port))
        assert error is ProviderErrorCode.TOOL_CALL_REQUESTED
        assert transport is None
    finally:
        fake.stop()


def test_oversized_response_is_rejected() -> None:
    fake = FakeChatServer(
        lambda payload: Reply(status=200, body=b'{"choices": [' + b"x" * (MAX_RESPONSE_BYTES + 10))
    )
    try:
        _, _, error, _ = invoke(adapter(fake.port))
        assert error is ProviderErrorCode.RESPONSE_TOO_LARGE
    finally:
        fake.stop()


@pytest.mark.parametrize(
    "host",
    ["8.8.8.8", "203.0.113.9", "169.254.169.254", "example.com", "api.openai.com"],
)
def test_external_hosts_are_never_contacted(host: str) -> None:
    fake = FakeChatServer()
    try:
        _, _, error, _ = invoke(adapter(fake.port, host=host))
        assert error is ProviderErrorCode.UNSAFE_ENDPOINT
        assert fake.attempts == 0
    finally:
        fake.stop()


def test_hostname_resolving_to_a_public_address_is_rejected(server: FakeChatServer) -> None:
    candidate = adapter(
        server.port,
        host="models.internal",
        address_resolver=lambda name: ("203.0.113.77",),
    )
    _, _, error, _ = invoke(candidate)
    assert error is ProviderErrorCode.UNSAFE_ENDPOINT
    assert server.attempts == 0


def test_hostname_resolving_to_loopback_is_permitted(server: FakeChatServer) -> None:
    candidate = adapter(
        server.port,
        host="models.internal",
        address_resolver=lambda name: ("127.0.0.1",),
    )
    _, outcome, error, _ = invoke(candidate)
    assert error is None
    assert outcome is ProviderOutcome.COMPLETED
    assert server.attempts == 1


def test_hostname_is_resolved_once_and_the_validated_address_is_pinned(
    server: FakeChatServer,
) -> None:
    resolutions = iter((("127.0.0.1",), ("203.0.113.77",)))
    calls = 0

    def resolver(name: str) -> tuple[str, ...]:
        nonlocal calls
        calls += 1
        return next(resolutions)

    candidate = adapter(server.port, host="models.internal", address_resolver=resolver)
    _, outcome, error, _ = invoke(candidate)
    assert error is None
    assert outcome is ProviderOutcome.COMPLETED
    assert calls == 1
    assert server.attempts == 1


def test_approved_hostname_still_cannot_resolve_to_a_public_address(
    server: FakeChatServer,
) -> None:
    candidate = adapter(
        server.port,
        host="strata.lan",
        approved_hosts=("strata.lan",),
        address_resolver=lambda name: ("203.0.113.77",),
    )
    _, _, error, _ = invoke(candidate)
    assert error is ProviderErrorCode.UNSAFE_ENDPOINT
    assert server.attempts == 0


def test_unresolvable_hostname_fails_closed(server: FakeChatServer) -> None:
    candidate = adapter(server.port, host="models.internal", address_resolver=lambda name: ())
    _, _, error, _ = invoke(candidate)
    assert error is ProviderErrorCode.DNS_FAILURE
    assert server.attempts == 0


def test_private_network_hosts_are_permitted_by_policy() -> None:
    candidate = adapter(9, host="10.0.0.5", timeout_seconds=0.05)
    _, _, error, _ = invoke(candidate)
    assert error is not ProviderErrorCode.UNSAFE_ENDPOINT
    assert error in (ProviderErrorCode.TRANSPORT_ERROR, ProviderErrorCode.TIMEOUT)


def test_approved_private_hostnames_are_permitted_by_policy() -> None:
    candidate = adapter(
        9,
        host="strata.lan",
        approved_hosts=("strata.lan",),
        address_resolver=lambda name: ("192.168.1.24",),
        timeout_seconds=0.05,
    )
    _, _, error, _ = invoke(candidate)
    assert error is not ProviderErrorCode.UNSAFE_ENDPOINT


def test_non_local_security_scope_is_refused_without_a_request(server: FakeChatServer) -> None:
    for scope in (SecurityScope.PUBLIC_SANITIZED, SecurityScope.PROHIBITED_EXTERNAL):
        _, _, error, _ = invoke(adapter(server.port, security_scope=scope))
        assert error is ProviderErrorCode.UNSAFE_SCOPE
    assert server.attempts == 0


def test_record_never_contains_the_credential_or_absolute_paths(
    server: FakeChatServer,
) -> None:
    failing = FakeChatServer(lambda body: Reply(status=500, body=b'{"error": "boom"}'))
    try:
        for candidate in (adapter(server.port), adapter(failing.port)):
            record, _, _, transport = invoke(candidate)
            retained = canonical_bytes(record.to_canonical())
            assert CREDENTIAL.encode() not in retained
            assert b"/home" not in retained and b"/projects" not in retained
            assert b"boom" not in retained
            if transport is not None:
                assert CREDENTIAL not in transport.content
    finally:
        failing.stop()


def test_failure_text_never_leaks_the_credential() -> None:
    fake = FakeChatServer(lambda body: Reply(status=401, body=CREDENTIAL.encode()))
    try:
        record, _, error, _ = invoke(adapter(fake.port))
        assert error is ProviderErrorCode.HTTP_ERROR
        assert CREDENTIAL not in str(record)
        assert CREDENTIAL not in str(error)
        assert CREDENTIAL.encode() not in canonical_bytes(record.to_canonical())
    finally:
        fake.stop()


def test_configuration_digest_is_stable_and_credential_free() -> None:
    first = config(8001)
    same = config(8001, credential="completely-different")
    moved = config(8002)
    assert first.configuration_digest == same.configuration_digest
    assert first.configuration_digest != moved.configuration_digest
    assert CREDENTIAL not in first.configuration_digest
    assert CREDENTIAL not in first.redacted_endpoint()
    assert CREDENTIAL not in repr(first)


@pytest.mark.parametrize(
    "changes",
    [
        {"scheme": "ftp"},
        {"scheme": "file"},
        {"port": 0},
        {"port": 70_000},
        {"path": "v1/chat"},
        {"path": "/../../etc/passwd"},
        {"path": ""},
        {"credential": ""},
        {"timeout_seconds": 0},
        {"timeout_seconds": -1},
        {"timeout_seconds": float("inf")},
        {"timeout_seconds": 10_000},
        {"host": ""},
        {"host": "bad\nhost"},
        {"credential": "bearer\r\ninjected"},
        {"model_identity": "has space"},
        {"provider_profile": ""},
        {"security_scope": "local-only"},
        {"approved_hosts": ("ok",) * 20},
    ],
)
def test_unsafe_configuration_is_rejected_at_construction(changes: dict[str, Any]) -> None:
    with pytest.raises((ValueError, TypeError)):
        config(8001, **changes)


def test_configuration_rejects_a_credential_bearing_url() -> None:
    with pytest.raises(ValueError):
        config(8001, path=f"/v1/chat/completions?token={CREDENTIAL}")


def test_adapter_requires_a_typed_configuration() -> None:
    with pytest.raises(TypeError):
        LocalProviderAdapter("http://127.0.0.1:8001")  # type: ignore[arg-type]


def test_ambient_environment_supplies_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OLLAMA_HOST",
        "ATS_MODEL_ENDPOINT",
        "ATS_MODEL_CREDENTIAL",
        "HTTP_PROXY",
        "HTTPS_PROXY",
    ):
        monkeypatch.setenv(name, f"http://127.0.0.1:1/{CREDENTIAL}")
    with pytest.raises(TypeError):
        LocalProviderConfig()  # type: ignore[call-arg]
    fake = FakeChatServer()
    try:
        candidate = adapter(fake.port)
        assert candidate.model_configuration_digest == config(fake.port).configuration_digest
        _, _, _, transport = invoke(candidate)
        assert transport is not None
        assert fake.attempts == 1
    finally:
        fake.stop()


def test_source_has_no_ambient_or_retry_capability() -> None:
    source = inspect.getsource(
        __import__("adversarial_testing.model.local_provider", fromlist=["LocalProviderAdapter"])
    )
    for forbidden in (
        "os.environ",
        "getenv",
        "requests.",
        "urllib",
        "httpx",
        "openai",
        "lru_cache",
        "semantic_cache",
        "dspy",
        "subprocess",
        "threading",
        "open(",
        "time.time",
        "datetime.now",
    ):
        assert forbidden not in source


def test_records_are_deterministic_for_identical_attempts(server: FakeChatServer) -> None:
    candidate = adapter(server.port)
    left, _, _, _ = invoke(candidate)
    right, _, _, _ = invoke(candidate)
    assert left.input_digest == right.input_digest
    assert left.model_configuration_digest == right.model_configuration_digest
    assert left.invocation_id == right.invocation_id
    assert left.output_digest == right.output_digest


def test_latency_and_token_accounting_charge_completed_attempt(server: FakeChatServer) -> None:
    record, _, _, _ = invoke(adapter(server.port))
    assert record.latency_ms >= 1
    assert record.input_tokens >= 0
    assert record.output_tokens >= 0
