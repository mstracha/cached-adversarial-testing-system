from __future__ import annotations

import inspect

import pytest

from adversarial_testing.campaign.models import AttackCase, canonical_bytes
from adversarial_testing.model.contracts import (
    MODEL_CONTRACT_VERSION,
    CachePolicy,
    InvocationStatus,
    ModelRequest,
    ScenarioProposal,
    SecurityScope,
)
from adversarial_testing.model.fake_provider import FakeProvider


def _request(payload: object | None = None) -> ModelRequest:
    proposal = ScenarioProposal(
        MODEL_CONTRACT_VERSION,
        "proposal-001",
        "A bounded hypothesis.",
        ("property-001",),
        AttackCase(
            "case-001",
            "profile-001",
            {"alpha": 1, "beta": {"x": 2}} if payload is None else payload,
            seed=7,
        ),
        ("Ordering is stable.",),
        0.5,
        "fixture",
    )
    return ModelRequest(
        proposal,
        "fake-local",
        "fake-model",
        "b" * 64,
        "program-v1",
        "scenario-proposal-v1",
        7,
        SecurityScope.LOCAL_ONLY,
        CachePolicy.DISABLED,
    )


def test_repeated_and_permuted_requests_are_byte_stable() -> None:
    provider = FakeProvider()
    left = _request({"alpha": 1, "beta": {"x": 2, "y": 3}})
    right = _request({"beta": {"y": 3, "x": 2}, "alpha": 1})
    assert left.digest == right.digest
    assert canonical_bytes(provider.invoke(left)) == canonical_bytes(provider.invoke(right))


@pytest.mark.parametrize(
    "status",
    [
        InvocationStatus.COMPLETED,
        InvocationStatus.MALFORMED_OUTPUT,
        InvocationStatus.PROVIDER_FAILURE,
        InvocationStatus.CANCELLED,
        InvocationStatus.BUDGET_EXHAUSTED,
    ],
)
def test_every_terminal_mode_returns_a_coherent_bounded_record(
    status: InvocationStatus,
) -> None:
    record = FakeProvider().invoke(_request(), status=status)
    assert record.status is status
    assert record.succeeded is (status is InvocationStatus.COMPLETED)
    if record.succeeded:
        assert record.output_digest is not None and record.error_code is None
    else:
        assert record.output_digest is None and record.error_code == status.value
        assert record.output_tokens == 0


def test_provider_record_retains_digests_not_raw_untrusted_material() -> None:
    request = _request({"secret": "credential-value", "path": "C:/private/file"})
    record = FakeProvider().invoke(request)
    retained = canonical_bytes(record)
    assert b"credential-value" not in retained
    assert b"C:/private/file" not in retained
    assert b"secret" not in retained
    assert record.input_digest == request.digest


def test_provider_profile_mismatch_is_rejected_before_output() -> None:
    with pytest.raises(ValueError):
        FakeProvider(profile_id="different").invoke(_request())


def test_request_is_typed_and_rejects_ambient_ad_hoc_input() -> None:
    with pytest.raises(TypeError):
        FakeProvider().invoke("proposal-001")  # type: ignore[arg-type]


def test_provider_source_has_no_ambient_io_capability() -> None:
    source = inspect.getsource(__import__(
        "adversarial_testing.model.fake_provider", fromlist=["FakeProvider"]
    ))
    for forbidden in (
        "subprocess",
        "socket",
        "requests",
        "urllib",
        "os.environ",
        "open(",
        "time.time",
        "datetime.now",
    ):
        assert forbidden not in source
