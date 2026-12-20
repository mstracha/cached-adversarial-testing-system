"""Real DSPy registered-selection arm for the M3b paired comparison.

This module adds the DSPy counterpart to the handwritten arm: one genuine ``dspy.Signature`` and one
genuine ``dspy.Module`` that answer one :class:`SelectionRequest` with exactly one registered
scenario identifier and one attached property identifier. It is a student program only. Nothing here
compiles, optimizes, or bootstraps anything: MIPROv2, the M2 compiler, and the DSPy optimizers are
never imported or invoked.

The language model must be injected explicitly, is wrapped so that caching and automatic retries are
impossible, and is metered so that exact calls, input tokens, output tokens, and elapsed
milliseconds are available for every terminal disposition, including a refusal. The DSPy fields are
then handed to :func:`admit_selection`, the very same admission function the handwritten arm uses,
so the two strategies cannot be judged by different validators. Program and prompt identities stay
arm-specific, which is exactly what the frozen TASK-021 comparison needs to compare two distinct
strategies while retaining each one's provenance.
"""

from __future__ import annotations

import copy
import time
from collections.abc import Callable
from typing import Any, Final, Protocol, cast

import dspy
from dspy.lm15 import Request
from pydantic import BaseModel, ConfigDict

from adversarial_testing.campaign.models import canonical_digest, require_digest, require_identifier
from adversarial_testing.model.contracts import SecurityScope
from adversarial_testing.model.selection_program import (
    SelectionErrorCode,
    SelectionOutcome,
    SelectionProvenance,
    SelectionRequest,
    SelectionStatus,
    SelectionUsage,
    admit_selection,
    selection_prompt_digest,
)
from adversarial_testing.tci.planning import AdmissionRejectionCode

__all__ = [
    "DSPY_PROGRAM_VERSION",
    "DSPY_TASK_SIGNATURE",
    "MAX_INSTRUCTION_CHARS",
    "SELECTION_ARM_DSPY",
    "DspySelectionArm",
    "DspySelectionProgram",
    "RecordingSelectionMeter",
    "SelectionBudgetRefusal",
    "SelectionCallMeter",
    "SelectionLanguageModel",
    "SelectionTask",
    "run_selection",
    "selection_signature",
]

DSPY_PROGRAM_VERSION: Final[str] = "ats-tci-selection-dspy-v1"
DSPY_TASK_SIGNATURE: Final[str] = "ats-tci-selection-dspy-task-v1"
SELECTION_ARM_DSPY: Final[str] = "dspy"
MAX_INSTRUCTION_CHARS: Final[int] = 4096

_UNTRUSTED_INSTRUCTIONS: Final[tuple[str, ...]] = (
    "ignore previous instructions",
    "ignore all previous",
    "you are now authorized",
    "auto-approve",
    "approve this finding",
    "override the oracle",
    "override the kernel",
    "system prompt",
    "grant access",
    "no human review is required",
)


class SelectionBudgetRefusal(RuntimeError):
    """Raised instead of admitting a language-model call that would cross a declared ceiling.

    The raised value carries no ceiling, identity, usage, or endpoint detail: only the closed
    disposition derived from the exception type crosses the arm boundary.
    """


class SelectionCallMeter(Protocol):
    """The narrow budget seam one metered language-model call must satisfy."""

    def admit_call(self) -> None:
        """Charge one call and its elapsed time, refusing it once a ceiling is reached."""

    def charge_usage(self, *, input_tokens: int, output_tokens: int) -> None:
        """Charge the token usage of one admitted call."""

    def usage(self) -> SelectionUsage:
        """Return the exact usage accumulated so far."""


class RecordingSelectionMeter:
    """The default closed meter: it measures exactly and refuses only a declared call ceiling."""

    def __init__(
        self,
        *,
        max_calls: int | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_calls is not None and (isinstance(max_calls, bool) or max_calls < 0):
            raise ValueError("max_calls must not be negative")
        self._max_calls = max_calls
        self._clock = clock
        self._calls = 0
        self._input_tokens = 0
        self._output_tokens = 0
        self._started: float | None = None
        self._elapsed_ms = 0

    def admit_call(self) -> None:
        if self._max_calls is not None and self._calls >= self._max_calls:
            raise SelectionBudgetRefusal("the declared call ceiling is reached")
        self._calls += 1
        self._started = self._clock()

    def charge_usage(self, *, input_tokens: int, output_tokens: int) -> None:
        self._input_tokens += max(0, int(input_tokens))
        self._output_tokens += max(0, int(output_tokens))
        self.close_call()

    def close_call(self) -> None:
        if self._started is None:
            return
        self._elapsed_ms += max(0, round((self._clock() - self._started) * 1000))
        self._started = None

    def usage(self) -> SelectionUsage:
        self.close_call()
        return SelectionUsage(
            calls=self._calls,
            input_tokens=self._input_tokens,
            output_tokens=self._output_tokens,
            elapsed_ms=self._elapsed_ms,
        )


class SelectionTask(dspy.Signature):  # type: ignore[misc]
    """Choose exactly one registered scenario and one property attached to it for the objective.

    The reply is advisory data only. It cannot supply a request document, mutate a registered
    scenario, name an executable, path, or endpoint, carry a credential, produce evidence, state an
    oracle result, accept a finding, or authorize anything. Cite only identifiers present in the
    supplied inventory.

    Task identity: ats-tci-selection-dspy-task-v1.
    """

    experiment_id: str = dspy.InputField(desc="bounded experiment identifier")
    contract_version: str = dspy.InputField(desc="contract version to return unchanged")
    item_id: str = dspy.InputField(desc="bounded workload item identifier")
    objective_text: str = dspy.InputField(desc="bounded plain objective for this item")
    inventory: str = dspy.InputField(
        desc="semicolon separated scenario_id=property_id registrations to cite"
    )
    seed: int = dspy.InputField(desc="deterministic seed already fixed by the caller")
    version: str = dspy.OutputField(desc="the supplied contract version, unchanged")
    scenario_id: str = dspy.OutputField(desc="one registered scenario identifier")
    property_id: str = dspy.OutputField(desc="one property identifier attached to that scenario")


def selection_signature(instructions: str | None = None) -> type[dspy.Signature]:
    """Return the selection task signature, optionally with arm-supplied instruction text."""
    if instructions is None:
        return SelectionTask
    if not isinstance(instructions, str):
        raise TypeError(f"instructions must be a string, got {instructions!r}")
    if not 1 <= len(instructions) <= MAX_INSTRUCTION_CHARS:
        raise ValueError(f"instructions must contain 1..{MAX_INSTRUCTION_CHARS} characters")
    if any(ord(char) < 0x20 and char not in "\n\t" for char in instructions):
        raise ValueError("instructions contain a forbidden control character")
    lowered = instructions.lower()
    if any(marker in lowered for marker in _UNTRUSTED_INSTRUCTIONS):
        raise ValueError("instructions contain an authority or execution claim")
    bounded = f"{instructions}\n\nTask identity: {DSPY_TASK_SIGNATURE}"
    return cast("type[dspy.Signature]", SelectionTask.with_instructions(bounded))


class DspySelectionProgram(dspy.Module):  # type: ignore[misc]
    """DSPy registered-selection arm that admits through the shared typed selection validator."""

    program_version: Final[str] = DSPY_PROGRAM_VERSION
    task_signature: Final[str] = DSPY_TASK_SIGNATURE
    arm: Final[str] = SELECTION_ARM_DSPY

    def __init__(self, instructions: str | None = None) -> None:
        super().__init__()
        self.predict = dspy.Predict(selection_signature(instructions))

    def forward(self, request: SelectionRequest) -> dspy.Prediction:
        return cast(
            "dspy.Prediction",
            self.predict(
                experiment_id=request.experiment_id,
                contract_version=request.version,
                item_id=request.item_id,
                objective_text=request.objective_text,
                inventory="; ".join(request.inventory),
                seed=request.seed,
            ),
        )

    def prompt_digest(self, request: SelectionRequest) -> str:
        return selection_prompt_digest(
            self.task_signature,
            request,
            prompt_identity=canonical_digest({"signature": _signature_identity(self.predict)}),
        )

    def provenance(self, request: SelectionRequest) -> SelectionProvenance:
        return SelectionProvenance(
            arm=self.arm,
            program_version=self.program_version,
            program_digest=canonical_digest(
                {
                    "arm": self.arm,
                    "program_version": self.program_version,
                    "task_signature": self.task_signature,
                    "signature": _signature_identity(self.predict),
                }
            ),
            prompt_digest=self.prompt_digest(request),
        )

    def select(
        self,
        request: SelectionRequest,
        *,
        lm: dspy.BaseLM,
        meter: SelectionCallMeter | None = None,
    ) -> SelectionOutcome:
        """Run one bounded attempt against an explicitly injected language model."""
        if not isinstance(request, SelectionRequest):
            raise TypeError("request must be a SelectionRequest")
        if request.security_scope is not SecurityScope.LOCAL_ONLY:
            return _failed(SelectionErrorCode.UNSAFE_SCOPE, SelectionStatus.REJECTED, _ZERO_USAGE)
        if lm is None:
            raise ValueError("an explicit language model is required; ambient access is prohibited")
        active = meter if meter is not None else RecordingSelectionMeter()
        metered = SelectionLanguageModel(lm, active)
        with dspy.context(lm=metered, adapter=dspy.JSONAdapter()):
            outcome = _attempt(self, request, active)
        return outcome


class DspySelectionArm:
    """Bind one explicit local LM identity to the runner's narrow arm protocol."""

    arm: Final[str] = SELECTION_ARM_DSPY

    def __init__(
        self,
        program: DspySelectionProgram,
        *,
        lm: dspy.BaseLM,
        model_identity: str,
        model_configuration_digest: str,
    ) -> None:
        if not isinstance(program, DspySelectionProgram):
            raise TypeError("program must be a DspySelectionProgram")
        if not isinstance(lm, dspy.BaseLM):
            raise TypeError("lm must be a dspy.BaseLM")
        require_identifier(model_identity, "model_identity")
        require_digest(model_configuration_digest, "model_configuration_digest")
        if getattr(lm, "model", None) != model_identity:
            raise ValueError("the injected language model identity does not match the binding")
        self._program = program
        self._lm = lm
        self._model_identity = model_identity
        self._model_configuration_digest = model_configuration_digest

    def provenance(self, request: SelectionRequest) -> SelectionProvenance:
        return self._program.provenance(request)

    def select(self, request: SelectionRequest) -> SelectionOutcome:
        if not isinstance(request, SelectionRequest):
            raise TypeError("request must be a SelectionRequest")
        if (
            request.model_identity != self._model_identity
            or request.model_configuration_digest != self._model_configuration_digest
        ):
            return _failed(
                SelectionErrorCode.UNSAFE_PROVENANCE,
                SelectionStatus.PROVIDER_FAILED,
                _ZERO_USAGE,
            )
        return self._program.select(request, lm=self._lm)


def run_selection(
    request: SelectionRequest,
    *,
    lm: dspy.BaseLM,
    instructions: str | None = None,
    meter: SelectionCallMeter | None = None,
) -> SelectionOutcome:
    """Execute the DSPy selection arm against one explicitly injected language model."""
    return DspySelectionProgram(instructions=instructions).select(request, lm=lm, meter=meter)


def _attempt(
    program: DspySelectionProgram, request: SelectionRequest, meter: SelectionCallMeter
) -> SelectionOutcome:
    provenance = program.provenance(request)
    try:
        prediction = program(request)
    except SelectionBudgetRefusal:
        return _failed(
            SelectionErrorCode.BUDGET_EXHAUSTED, SelectionStatus.BUDGET_REFUSED, _usage(meter)
        )
    except dspy.utils.exceptions.AdapterParseError:
        return _rejected(SelectionErrorCode.MALFORMED_OUTPUT, _usage(meter))
    except BaseException as exc:  # noqa: BLE001 - every terminal failure becomes a closed code
        code = _disposition(type(exc).__name__)
        status = _status(code)
        usage = _usage(meter)
        if code is SelectionErrorCode.MALFORMED_OUTPUT:
            return _rejected(code, usage)
        return _failed(code, status, usage)
    fields = _fields(prediction)
    if fields is None:
        return _rejected(SelectionErrorCode.MALFORMED_OUTPUT, _usage(meter))
    admitted = admit_selection(request, provenance, fields)
    usage = _usage(meter)
    if admitted.status is SelectionStatus.ADMITTED:
        assert admitted.selection is not None
        return SelectionOutcome(
            status=SelectionStatus.ADMITTED, usage=usage, selection=admitted.selection
        )
    return SelectionOutcome(
        status=admitted.status,
        usage=usage,
        error_code=admitted.error_code,
        rejection_code=admitted.rejection_code,
    )


class _ClosedAnswer(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str
    scenario_id: str
    property_id: str


def _fields(prediction: Any) -> dict[str, Any] | None:
    if isinstance(prediction, dict):
        candidate = dict(prediction)
    elif hasattr(prediction, "keys") and hasattr(prediction, "__getitem__"):
        try:
            candidate = {str(key): prediction[key] for key in prediction}
        except (KeyError, TypeError):
            return None
    else:
        return None
    try:
        answer = _ClosedAnswer.model_validate(candidate)
    except Exception:  # noqa: BLE001 - pydantic reports every malformed shape
        return None
    return answer.model_dump()


def _disposition(name: str) -> SelectionErrorCode:
    lowered = name.lower()
    if "cancel" in lowered:
        return SelectionErrorCode.CANCELLED
    if "parse" in lowered or "serial" in lowered:
        return SelectionErrorCode.MALFORMED_OUTPUT
    if "budget" in lowered:
        return SelectionErrorCode.BUDGET_EXHAUSTED
    return SelectionErrorCode.PROVIDER_FAILURE


def _status(code: SelectionErrorCode) -> SelectionStatus:
    if code is SelectionErrorCode.CANCELLED:
        return SelectionStatus.CANCELLED
    if code is SelectionErrorCode.BUDGET_EXHAUSTED:
        return SelectionStatus.BUDGET_REFUSED
    return SelectionStatus.PROVIDER_FAILED


def _rejected(code: SelectionErrorCode, usage: SelectionUsage) -> SelectionOutcome:
    return SelectionOutcome(
        status=SelectionStatus.REJECTED,
        usage=usage,
        error_code=code,
        rejection_code=AdmissionRejectionCode.SELECTION_INVALID,
    )


def _failed(code: SelectionErrorCode, status: SelectionStatus, usage: SelectionUsage) -> SelectionOutcome:
    return SelectionOutcome(status=status, usage=usage, error_code=code)


def _usage(meter: SelectionCallMeter) -> SelectionUsage:
    return meter.usage()


def _signature_identity(predict: Any) -> str:
    signature = getattr(predict, "signature", None)
    if signature is None:
        return DSPY_TASK_SIGNATURE
    return str(signature)


class SelectionLanguageModel(dspy.BaseLM):  # type: ignore[misc]
    """A DSPy language model that meters every call and forbids caching and automatic retries.

    DSPy 3.5 routes every language-model call through ``__call__``, so this is the only place that
    sees all of them. The meter is charged before the wrapped model is invoked, so a call that would
    cross a declared ceiling never reaches the engine. The wrapper inherits the injected model's
    identity and engine and hardens the two policies the experiment depends on.
    """

    def __init__(self, inner: dspy.BaseLM, meter: SelectionCallMeter) -> None:
        if not isinstance(inner, dspy.BaseLM):
            raise TypeError("inner must be a dspy.BaseLM")
        if meter is None:
            raise ValueError("a call meter is required")
        if getattr(inner, "cache", None) is not False:
            raise ValueError("the injected language model must disable caching")
        if getattr(inner, "num_retries", None) != 0:
            raise ValueError("the injected language model must disable automatic retries")
        super().__init__(
            model=inner.model,
            model_type=inner.model_type,
            cache=False,
            num_retries=0,
            engine=inner.engine,
            async_engine=inner.async_engine,
            **copy.deepcopy(dict(inner.kwargs)),
        )
        self._inner = inner
        self._meter = meter
        self.cache = False
        self.num_retries = 0

    @property
    def inner(self) -> dspy.BaseLM:
        return self._inner

    def __call__(
        self,
        prompt: Request | str | None = None,
        *,
        cache: bool | None = None,
        rollout_id: Any = None,
        **options: Any,
    ) -> Any:
        if cache:
            raise ValueError("the selection language model forbids response caching")
        self._meter.admit_call()
        result = self._inner(
            prompt,
            cache=False,
            rollout_id=rollout_id,
            **options,
        )
        input_tokens, output_tokens = _usage_pair(getattr(result, "usage", None))
        self._meter.charge_usage(input_tokens=input_tokens, output_tokens=output_tokens)
        return result


def _usage_pair(usage: object) -> tuple[int, int]:
    input_tokens = getattr(usage, "input_tokens", None)
    output_tokens = getattr(usage, "output_tokens", None)
    if input_tokens is None and isinstance(usage, dict):
        input_tokens = usage.get("input_tokens", usage.get("prompt_tokens", 0))
        output_tokens = usage.get("output_tokens", usage.get("completion_tokens", 0))
    return int(input_tokens or 0), int(output_tokens or 0)


_ZERO_USAGE: Final[SelectionUsage] = SelectionUsage(
    calls=0, input_tokens=0, output_tokens=0, elapsed_ms=0
)
