"""Deterministic, I/O-free provider used to test the model boundary."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from adversarial_testing.campaign.models import canonical_digest
from adversarial_testing.model.contracts import (
    MODEL_CONTRACT_VERSION,
    InvocationStatus,
    ModelInvocationRecord,
    ModelRequest,
)

_ERROR_CODES: Final[dict[InvocationStatus, str]] = {
    InvocationStatus.MALFORMED_OUTPUT: "malformed_output",
    InvocationStatus.PROVIDER_FAILURE: "provider_failure",
    InvocationStatus.CANCELLED: "cancelled",
    InvocationStatus.BUDGET_EXHAUSTED: "budget_exhausted",
}


@dataclass(frozen=True, slots=True)
class FakeProvider:
    """Return bounded records derived solely from canonical request identity."""

    profile_id: str = "fake-local"

    def invoke(
        self,
        request: ModelRequest,
        *,
        status: InvocationStatus = InvocationStatus.COMPLETED,
    ) -> ModelInvocationRecord:
        if not isinstance(request, ModelRequest):
            raise TypeError("request must be a ModelRequest")
        if not isinstance(status, InvocationStatus):
            raise TypeError("status must be an InvocationStatus")
        if request.provider_profile != self.profile_id:
            raise ValueError("request provider_profile does not match this provider")

        request_digest = request.digest
        invocation_id = f"fake:{request_digest[:32]}"
        output_digest = (
            canonical_digest(
                {
                    "request_digest": request_digest,
                    "output_schema": request.output_schema,
                    "status": status.value,
                }
            )
            if status is InvocationStatus.COMPLETED
            else None
        )
        return ModelInvocationRecord(
            version=MODEL_CONTRACT_VERSION,
            invocation_id=invocation_id,
            provider_profile=request.provider_profile,
            model_identity=request.model_identity,
            model_configuration_digest=request.model_configuration_digest,
            program_version=request.program_version,
            input_digest=request_digest,
            output_schema=request.output_schema,
            seed=request.seed,
            security_scope=request.security_scope,
            requested_cache_policy=request.requested_cache_policy,
            input_tokens=len(request_digest),
            output_tokens=32 if status is InvocationStatus.COMPLETED else 0,
            latency_ms=1,
            status=status,
            output_digest=output_digest,
            error_code=None if status is InvocationStatus.COMPLETED else _ERROR_CODES[status],
        )
