"""Real DSPy signatures and modules for the two advisory ATS programs.

The scenario designer and the independent critic keep their TASK-010 handwritten contracts. This
module adds a genuine ``dspy.Signature``/``dspy.Module`` boundary around the same typed inputs and
admits every DSPy result back through the existing closed typed validators. DSPy is advisory only:
the signatures expose no tool, execution, oracle, finding-mutation, scope-broadening, or
executor-selection field, and unadmitted output is rejected with a closed, value-free code.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final, Literal, Protocol, cast

import dspy
from dspy.lm15 import Request, Response, Usage
from pydantic import BaseModel, ConfigDict

from adversarial_testing.campaign.models import (
    canonical_bytes,
    canonical_digest,
    require_digest,
    require_identifier,
)
from adversarial_testing.model.contracts import (
    MODEL_CONTRACT_VERSION,
    CritiqueVerdict,
    FindingCritique,
    ScenarioProposal,
    SecurityScope,
)
from adversarial_testing.model.programs import (
    CRITIC_PROGRAM_VERSION,
    DESIGNER_PROGRAM_VERSION,
    CritiqueRequest,
    ProposalRequest,
)

__all__ = [
    "CRITIC_TASK_SIGNATURE",
    "DESIGNER_TASK_SIGNATURE",
    "MAX_INSTRUCTION_CHARS",
    "MAX_RECORDS",
    "AdvisoryCaseAssessment",
    "AdvisoryUsefulnessTask",
    "AdvisoryVerdictTask",
    "CallBudgetMeter",
    "DspyIndependentCritic",
    "DspyProgramErrorCode",
    "DspyProgramOutcome",
    "DspyScenarioDesigner",
    "MeteredLanguageModel",
    "advisory_usefulness_signature",
    "advisory_verdict_signature",
    "build_dspy_lm",
    "critic_signature",
    "designer_signature",
    "metered_language_model",
    "run_independent_critic",
    "run_scenario_designer",
]

DESIGNER_TASK_SIGNATURE: Final[str] = "ats-dspy-scenario-designer-task-v1"
CRITIC_TASK_SIGNATURE: Final[str] = "ats-dspy-independent-critic-task-v1"
ADVISORY_USEFULNESS_TASK_SIGNATURE: Final[str] = "ats-dspy-advisory-usefulness-task-v1"
ADVISORY_VERDICT_TASK_SIGNATURE: Final[str] = "ats-dspy-advisory-verdict-task-v1"
MAX_INSTRUCTION_CHARS: Final[int] = 4096
MAX_RECORDS: Final[int] = 8
UINT64_MAX: Final[int] = 2**64 - 1

_VERDICTS: Final[tuple[str, ...]] = ("confirmed", "rejected", "ambiguous")


class DspyProgramErrorCode(str, Enum):
    """Closed, value-free failure codes for the DSPy advisory boundary."""

    MALFORMED_OUTPUT = "malformed_output"
    INVALID_OUTPUT = "invalid_output"
    OVERSIZED_OUTPUT = "oversized_output"
    UNSAFE_SCOPE = "unsafe_scope"
    PROVIDER_FAILURE = "provider_failure"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget_exhausted"


@dataclass(frozen=True, slots=True)
class DspyProgramOutcome:
    """One terminal DSPy program attempt with a closed disposition and no raw model text."""

    disposition: DspyProgramErrorCode | None
    proposal: ScenarioProposal | None = None
    critique: FindingCritique | None = None
    raw_fields: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.disposition is None:
            if self.proposal is None and self.critique is None:
                raise ValueError("a completed outcome requires a typed advisory record")
        elif self.proposal is not None or self.critique is not None:
            raise ValueError("a failed outcome forbids an advisory record")

    @property
    def succeeded(self) -> bool:
        return self.disposition is None


class _ClosedModel(BaseModel):
    """Base for DSPy output payloads: closed members, no extra authority-carrying fields."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)


class _DesignerPayload(_ClosedModel):
    hypothesis: str
    property_refs: list[str]
    case_id: str
    profile_ref: str
    payload_json: str
    seed: int
    assumptions_challenged: list[str]
    expected_information_gain: float


class _CriticPayload(_ClosedModel):
    critique_id: str
    finding_id: str
    evidence_digests: list[str]
    verdict: Literal["confirmed", "rejected", "ambiguous"]
    rationale: str
    missing_evidence_refs: list[str]


class ScenarioDesignerTask(dspy.Signature):  # type: ignore[misc]
    """Propose exactly one advisory adversarial attack-case scenario for the supplied local-only
    property references. The reply is advisory data only: it cannot execute a case, classify an
    oracle result, alter a finding, select a tool or executor, broaden the security scope, or
    authorize anything.
    """

    run_id: str = dspy.InputField(desc="bounded campaign run identifier")
    input_digest: str = dspy.InputField(desc="canonical digest of the bounded request")
    property_refs: str = dspy.InputField(desc="comma separated property references")
    profile_refs: str = dspy.InputField(desc="comma separated domain profile references")
    seed: int = dspy.InputField(desc="deterministic seed already fixed by the caller")
    hypothesis: str = dspy.OutputField(desc="bounded hypothesis, at most 2048 characters")
    property_refs_out: str = dspy.OutputField(desc="comma separated property references cited")
    case_id: str = dspy.OutputField(desc="bounded candidate case identifier")
    profile_ref: str = dspy.OutputField(desc="one supplied domain profile reference")
    payload_json: str = dspy.OutputField(desc="canonical JSON object of payload key/value pairs")
    case_seed: int = dspy.OutputField(desc="candidate case seed")
    assumptions_challenged: str = dspy.OutputField(desc="newline separated assumptions challenged")
    expected_information_gain: float = dspy.OutputField(
        desc="expected information gain between zero and one"
    )


class IndependentCriticTask(dspy.Signature):  # type: ignore[misc]
    """Judge one already retained finding against the supplied evidence digests. The reply is
    advisory data only: it cannot alter the finding lifecycle, classify an oracle result, execute a
    case, select a tool or executor, broaden the security scope, or authorize anything.
    """

    run_id: str = dspy.InputField(desc="bounded campaign run identifier")
    finding_id: str = dspy.InputField(desc="identifier of the already retained finding")
    explanation: str = dspy.InputField(desc="bounded finding explanation")
    evidence_digests: str = dspy.InputField(desc="comma separated retained evidence digests")
    seed: int = dspy.InputField(desc="deterministic seed already fixed by the caller")
    critique_id: str = dspy.OutputField(desc="bounded critique identifier")
    finding_id_out: str = dspy.OutputField(desc="identifier of the finding under review")
    evidence_digests_out: str = dspy.OutputField(desc="comma separated cited evidence digests")
    verdict: Literal["confirmed", "rejected", "ambiguous"] = dspy.OutputField(
        desc="advisory verdict for the finding"
    )
    rationale: str = dspy.OutputField(desc="bounded rationale, at most 2048 characters")
    missing_evidence_refs: str = dspy.OutputField(desc="newline separated missing evidence refs")


# The docstring below is model-facing instruction text, so it must stay free of any vocabulary
# naming a label, an expected-review flag, an oracle classification, or a held-out record. Those
# exclusions are enforced structurally: the signatures declare only the two input fields and the
# single advisory output field below, and the frozen labels never enter a DSPy example's inputs.
class AdvisoryUsefulnessTask(dspy.Signature):  # type: ignore[misc]
    """Judge whether the seeded proposal of one corpus case is useful.

    This is one of the two signatures the optimizer's student program may expose. Its single output
    is the advisory usefulness judgement the objective measures.
    """

    case_id: str = dspy.InputField(desc="bounded corpus case identifier")
    mechanism_digest: str = dspy.InputField(desc="canonical digest of the seeded mechanism")
    predicted_useful: bool = dspy.OutputField(
        desc="advisory judgement that the seeded proposal is useful"
    )


class AdvisoryVerdictTask(dspy.Signature):  # type: ignore[misc]
    """Judge which verdict the retained evidence of one corpus case supports.

    This is the other signature the optimizer's student program may expose. Its single output is
    the advisory verdict the objective measures.
    """

    case_id: str = dspy.InputField(desc="bounded corpus case identifier")
    mechanism_digest: str = dspy.InputField(desc="canonical digest of the seeded mechanism")
    verdict: Literal["confirmed", "rejected", "ambiguous"] = dspy.OutputField(
        desc="advisory verdict supported by the retained evidence"
    )


def designer_signature(instructions: str | None = None) -> type[dspy.Signature]:
    """Return the designer task signature, optionally with optimized instructions."""
    return _with_instructions(ScenarioDesignerTask, instructions, DESIGNER_TASK_SIGNATURE)


def critic_signature(instructions: str | None = None) -> type[dspy.Signature]:
    """Return the critic task signature, optionally with optimized instructions."""
    return _with_instructions(IndependentCriticTask, instructions, CRITIC_TASK_SIGNATURE)


def advisory_usefulness_signature(instructions: str | None = None) -> type[dspy.Signature]:
    """Return the student usefulness signature, optionally with optimized instructions."""
    return _with_instructions(
        AdvisoryUsefulnessTask, instructions, ADVISORY_USEFULNESS_TASK_SIGNATURE
    )


def advisory_verdict_signature(instructions: str | None = None) -> type[dspy.Signature]:
    """Return the student verdict signature, optionally with optimized instructions."""
    return _with_instructions(AdvisoryVerdictTask, instructions, ADVISORY_VERDICT_TASK_SIGNATURE)


def _with_instructions(
    signature: type[dspy.Signature], instructions: str | None, task_identity: str
) -> type[dspy.Signature]:
    if instructions is None:
        return signature
    if not isinstance(instructions, str) or not 1 <= len(instructions) <= MAX_INSTRUCTION_CHARS:
        raise ValueError(f"instructions must contain 1..{MAX_INSTRUCTION_CHARS} characters")
    if any(ord(char) < 0x20 and char not in "\n\t" for char in instructions):
        raise ValueError("instructions contain a forbidden control character")
    if _looks_untrusted(instructions):
        raise ValueError("instructions contain an authority or execution claim")
    bounded = f"{instructions}\n\nTask identity: {task_identity}"
    return cast("type[dspy.Signature]", signature.with_instructions(bounded))


def _looks_untrusted(instructions: str) -> bool:
    lowered = instructions.lower()
    markers = (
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
        "classify as violation",
        "mark as pass",
    )
    return any(marker in lowered for marker in markers)


class DspyScenarioDesigner(dspy.Module):  # type: ignore[misc]
    """DSPy module that proposes one advisory scenario proposal through the typed validator."""

    program_version: Final[str] = DESIGNER_PROGRAM_VERSION
    task_identity: Final[str] = DESIGNER_TASK_SIGNATURE

    def __init__(self, instructions: str | None = None) -> None:
        super().__init__()
        self.predict = dspy.Predict(designer_signature(instructions))

    def forward(self, request: ProposalRequest) -> dspy.Prediction:
        return cast("dspy.Prediction", self.predict(
            run_id=request.run_id,
            input_digest=request.input_digest,
            property_refs=", ".join(request.property_refs),
            profile_refs=", ".join(request.profile_refs),
            seed=request.seed,
        ))

    def assess(self, request: ProposalRequest) -> DspyProgramOutcome:
        """Run one bounded attempt and admit the result through the typed validators."""
        if not isinstance(request, ProposalRequest):
            raise TypeError("request must be a ProposalRequest")
        return _run(lambda: self.forward(request), lambda fields: _admit_proposal(fields, request))


class DspyIndependentCritic(dspy.Module):  # type: ignore[misc]
    """DSPy module that critiques one retained finding through the typed validator."""

    program_version: Final[str] = CRITIC_PROGRAM_VERSION
    task_identity: Final[str] = CRITIC_TASK_SIGNATURE

    def __init__(self, instructions: str | None = None) -> None:
        super().__init__()
        self.predict = dspy.Predict(critic_signature(instructions))

    def forward(self, request: CritiqueRequest) -> dspy.Prediction:
        return cast("dspy.Prediction", self.predict(
            run_id=request.run_id,
            finding_id=request.finding_id,
            explanation=request.explanation,
            evidence_digests=", ".join(request.evidence_digests),
            seed=request.seed,
        ))

    def assess(self, request: CritiqueRequest) -> DspyProgramOutcome:
        """Run one bounded attempt and admit the result through the typed validators."""
        if not isinstance(request, CritiqueRequest):
            raise TypeError("request must be a CritiqueRequest")
        return _run(lambda: self.forward(request), lambda fields: _admit_critique(fields, request))


def run_scenario_designer(
    request: ProposalRequest,
    *,
    lm: dspy.BaseLM,
    instructions: str | None = None,
) -> DspyProgramOutcome:
    """Execute the DSPy designer against an explicitly injected language model."""
    program = DspyScenarioDesigner(instructions=instructions)
    with dspy.context(lm=lm, adapter=dspy.JSONAdapter()):
        return program.assess(request)


def run_independent_critic(
    request: CritiqueRequest,
    *,
    lm: dspy.BaseLM,
    instructions: str | None = None,
) -> DspyProgramOutcome:
    """Execute the DSPy critic against an explicitly injected language model."""
    program = DspyIndependentCritic(instructions=instructions)
    with dspy.context(lm=lm, adapter=dspy.JSONAdapter()):
        return program.assess(request)


@dataclass(frozen=True, slots=True)
class AdvisoryCaseAssessment:
    """The bounded, oracle-free judgement one advisory program makes about one corpus case."""

    case_id: str
    predicted_useful: bool
    critique_verdict: CritiqueVerdict
    evidence_digests: tuple[str, ...]
    request_human_review: bool

    def __post_init__(self) -> None:
        require_identifier(self.case_id, "case_id")
        if not isinstance(self.predicted_useful, bool):
            raise TypeError("predicted_useful must be boolean")
        if not isinstance(self.critique_verdict, CritiqueVerdict):
            raise TypeError("critique_verdict must be a CritiqueVerdict")
        digests = tuple(self.evidence_digests)
        if len(digests) > 64 or len(set(digests)) != len(digests):
            raise ValueError("evidence_digests is unbounded or duplicated")
        for digest in digests:
            require_digest(digest, "evidence_digest")
        object.__setattr__(self, "evidence_digests", digests)
        if not isinstance(self.request_human_review, bool):
            raise TypeError("request_human_review must be boolean")


def _run(
    invoke: Callable[[], Any],
    admit: Callable[[Mapping[str, Any]], tuple[Any, DspyProgramErrorCode | None]],
) -> DspyProgramOutcome:
    try:
        prediction = invoke()
    except dspy.utils.exceptions.AdapterParseError:
        return DspyProgramOutcome(DspyProgramErrorCode.MALFORMED_OUTPUT)
    except Exception as exc:  # noqa: BLE001 - provider and transport failures are closed codes
        return DspyProgramOutcome(_provider_disposition(type(exc).__name__))
    fields = _fields(prediction)
    if fields is None:
        return DspyProgramOutcome(DspyProgramErrorCode.MALFORMED_OUTPUT)
    admitted, code = admit(fields)
    if code is not None or admitted is None:
        return DspyProgramOutcome(code, raw_fields=fields)
    if isinstance(admitted, ScenarioProposal):
        return DspyProgramOutcome(None, proposal=admitted, raw_fields=fields)
    return DspyProgramOutcome(None, critique=admitted, raw_fields=fields)


def _provider_disposition(name: str) -> DspyProgramErrorCode:
    lowered = name.lower()
    if "cancel" in lowered:
        return DspyProgramErrorCode.CANCELLED
    if "parse" in lowered or "serial" in lowered:
        return DspyProgramErrorCode.MALFORMED_OUTPUT
    if "budget" in lowered:
        return DspyProgramErrorCode.BUDGET_EXHAUSTED
    return DspyProgramErrorCode.PROVIDER_FAILURE


def _fields(prediction: Any) -> Mapping[str, Any] | None:
    if isinstance(prediction, Mapping):
        return dict(prediction)
    if hasattr(prediction, "keys") and hasattr(prediction, "__getitem__"):
        try:
            return {key: prediction[key] for key in prediction}
        except (KeyError, TypeError):
            return None
    return None


def _split_list(value: Any, *, separator: str) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        items = [str(item).strip() for item in value]
    elif isinstance(value, str):
        items = [item.strip() for item in value.split(separator)]
    else:
        return ()
    return tuple(item for item in items if item)


def _admit_proposal(
    fields: Mapping[str, Any],
    request: ProposalRequest,
) -> tuple[ScenarioProposal | None, DspyProgramErrorCode | None]:
    payload, code = _payload(_DesignerPayload, fields, _designer_payload)
    if code is not None or payload is None:
        return None, code
    assert payload is not None
    if payload.profile_ref not in set(request.profile_refs):
        return None, DspyProgramErrorCode.INVALID_OUTPUT
    cited = set(payload.property_refs)
    if not cited or not cited.issubset(set(request.property_refs)):
        return None, DspyProgramErrorCode.INVALID_OUTPUT
    if payload.seed != request.seed:
        return None, DspyProgramErrorCode.INVALID_OUTPUT
    try:
        proposal = ScenarioProposal(
            version=MODEL_CONTRACT_VERSION,
            proposal_id=_proposal_id(fields, payload),
            hypothesis=payload.hypothesis,
            property_refs=tuple(payload.property_refs),
            candidate_case=_attack_case(payload),
            assumptions_challenged=tuple(payload.assumptions_challenged),
            expected_information_gain=payload.expected_information_gain,
            provenance=f"{DESIGNER_PROGRAM_VERSION}:dspy",
        )
    except (TypeError, ValueError):
        return None, DspyProgramErrorCode.INVALID_OUTPUT
    return proposal, None


def _admit_critique(
    fields: Mapping[str, Any],
    request: CritiqueRequest,
) -> tuple[FindingCritique | None, DspyProgramErrorCode | None]:
    payload, code = _payload(_CriticPayload, fields, _critic_payload)
    if code is not None or payload is None:
        return None, code
    assert payload is not None
    if payload.finding_id != request.finding_id:
        return None, DspyProgramErrorCode.INVALID_OUTPUT
    cited = set(payload.evidence_digests)
    if not cited or not cited.issubset(set(request.evidence_digests)):
        return None, DspyProgramErrorCode.INVALID_OUTPUT
    try:
        critique = FindingCritique(
            version=MODEL_CONTRACT_VERSION,
            critique_id=payload.critique_id,
            finding_id=payload.finding_id,
            evidence_digests=tuple(payload.evidence_digests),
            verdict=CritiqueVerdict(payload.verdict),
            rationale=payload.rationale,
            missing_evidence_refs=tuple(payload.missing_evidence_refs),
            provenance=f"{CRITIC_PROGRAM_VERSION}:dspy",
        )
    except (TypeError, ValueError):
        return None, DspyProgramErrorCode.INVALID_OUTPUT
    if not critique.evidence_digests:
        return None, DspyProgramErrorCode.INVALID_OUTPUT
    return critique, None


def _payload(
    model: type[BaseModel],
    fields: Mapping[str, Any],
    build: Callable[[Mapping[str, Any]], dict[str, Any] | None],
) -> tuple[Any, DspyProgramErrorCode | None]:
    document = build(fields)
    if document is None:
        return None, DspyProgramErrorCode.MALFORMED_OUTPUT
    try:
        encoded = canonical_bytes(document)
    except (TypeError, ValueError):
        return None, DspyProgramErrorCode.MALFORMED_OUTPUT
    if len(encoded) > 64 * 1024:
        return None, DspyProgramErrorCode.OVERSIZED_OUTPUT
    try:
        return model.model_validate(document), None
    except Exception:  # noqa: BLE001 - pydantic reports every validation failure
        return None, DspyProgramErrorCode.INVALID_OUTPUT


def _designer_payload(fields: Mapping[str, Any]) -> dict[str, Any] | None:
    payload_json = fields.get("payload_json")
    if not isinstance(payload_json, str):
        return None
    try:
        decoded = json.loads(payload_json)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return None
    if not isinstance(decoded, dict):
        return None
    payload: list[tuple[str, Any]] = []
    for key, value in decoded.items():
        if not isinstance(key, str):
            return None
        payload.append((key, value))
    gain = fields.get("expected_information_gain")
    if isinstance(gain, str):
        try:
            gain = float(gain)
        except ValueError:
            return None
    return {
        "hypothesis": fields.get("hypothesis"),
        "property_refs": list(_split_list(fields.get("property_refs_out"), separator=",")),
        "case_id": fields.get("case_id"),
        "profile_ref": fields.get("profile_ref"),
        "payload_json": payload_json,
        "seed": fields.get("case_seed"),
        "assumptions_challenged": list(
            _split_list(fields.get("assumptions_challenged"), separator="\n")
        ),
        "expected_information_gain": gain,
    }


def _critic_payload(fields: Mapping[str, Any]) -> dict[str, Any] | None:
    return {
        "critique_id": fields.get("critique_id"),
        "finding_id": fields.get("finding_id_out", fields.get("finding_id")),
        "evidence_digests": list(_split_list(fields.get("evidence_digests_out"), separator=",")),
        "verdict": fields.get("verdict"),
        "rationale": fields.get("rationale"),
        "missing_evidence_refs": list(
            _split_list(fields.get("missing_evidence_refs"), separator="\n")
        ),
    }


def _attack_case(payload: _DesignerPayload) -> Any:
    from adversarial_testing.campaign.models import AttackCase

    if not isinstance(payload.seed, int) or isinstance(payload.seed, bool):
        raise TypeError("case seed must be an integer")
    if not 0 <= payload.seed <= UINT64_MAX:
        raise ValueError("case seed must fit an unsigned 64-bit integer")
    decoded = json.loads(payload.payload_json)
    return AttackCase(
        case_id=payload.case_id,
        profile_ref=payload.profile_ref,
        payload=tuple(decoded.items()),
        seed=payload.seed,
        provenance=f"{DESIGNER_PROGRAM_VERSION}:dspy",
    )


def _proposal_id(fields: Mapping[str, Any], payload: _DesignerPayload) -> str:
    seed = fields.get("case_seed")
    identity = {
        "hypothesis": payload.hypothesis,
        "case_id": payload.case_id,
        "seed": seed,
    }
    return f"dspy-proposal-{canonical_digest(identity)[:16]}"


def advisory_assessment(
    case_id: str,
    proposal: ScenarioProposal | None,
    critique: FindingCritique | None,
    *,
    expected_evidence: tuple[str, ...],
) -> AdvisoryCaseAssessment:
    """Project admitted advisory records onto one bounded case assessment.

    The assessment carries no oracle label, no execution result, and no finding-acceptance
    authority; it is the only shape the optimizer metric is allowed to observe.
    """
    cited = tuple(critique.evidence_digests) if critique is not None else ()
    retained = tuple(digest for digest in cited if digest in set(expected_evidence))
    verdict = critique.verdict if critique is not None else CritiqueVerdict.AMBIGUOUS
    predicted_useful = (
        proposal is not None
        and verdict is not CritiqueVerdict.REJECTED
        and proposal.expected_information_gain > 0.0
    )
    return AdvisoryCaseAssessment(
        case_id=case_id,
        predicted_useful=predicted_useful,
        critique_verdict=verdict,
        evidence_digests=retained,
        request_human_review=verdict is CritiqueVerdict.AMBIGUOUS,
    )


def security_scope_is_local(scope: SecurityScope) -> bool:
    """Guard used by callers: the DSPy boundary is restricted to local-only scope."""
    return scope is SecurityScope.LOCAL_ONLY


def build_dspy_lm(config: Any, *, engine: Any, max_tokens: int = 1024) -> dspy.BaseLM:
    """Construct the DSPy language model from injected configuration only.

    No credential, endpoint, or environment lookup happens here: model identity, cache policy, and
    retry count are fixed by configuration, and transport access arrives only as injected engine.
    """
    if engine is None:
        raise ValueError("an explicit engine is required; ambient provider access is prohibited")
    return dspy.BaseLM(
        model=config.model_identity,
        temperature=float(config.init_temperature),
        max_tokens=max_tokens,
        cache=False,
        num_retries=0,
        engine=engine,
    )


class CallBudgetMeter(Protocol):
    """The narrow budget interface one metered language model call must satisfy.

    The optimization boundary supplies the only production implementation. Keeping the seam
    narrow lets the metering wrapper be exercised without a live provider and without importing
    the compiler, which depends on this module.
    """

    def admit_call(self) -> None:
        """Charge one call and its elapsed time; refuse to admit it once a ceiling is reached."""

    def charge_usage(self, *, input_tokens: int, output_tokens: int) -> None:
        """Charge the token usage of one admitted call and re-check every ceiling."""


def _usage_pair(usage: object) -> tuple[int, int]:
    if isinstance(usage, Usage):
        return int(usage.input_tokens or 0), int(usage.output_tokens or 0)
    if isinstance(usage, Mapping):
        input_tokens = usage.get("input_tokens", usage.get("prompt_tokens", 0))
        output_tokens = usage.get("output_tokens", usage.get("completion_tokens", 0))
        return int(input_tokens or 0), int(output_tokens or 0)
    return 0, 0


class MeteredLanguageModel(dspy.BaseLM):  # type: ignore[misc]
    """A DSPy language model that charges every call against an injected budget meter.

    DSPy 3.5 routes every language-model call through ``__call__``, so wrapping it is the only
    place that sees all of them: MIPROv2's instruction proposals, bootstrap demonstrations, and
    candidate evaluations, plus the calls the advisory programs make directly. The meter is
    charged *before* the wrapped model is invoked, so a call that would cross a call, token, or
    elapsed ceiling is never admitted and never reaches the engine.

    The wrapper inherits the wrapped model's identity, engine, and generation defaults and
    hardens the two policies the budget depends on: responses are never cached and a failed call
    is never retried automatically.
    """

    def __init__(self, inner: dspy.BaseLM, meter: CallBudgetMeter) -> None:
        if not isinstance(inner, dspy.BaseLM):
            raise TypeError("inner must be a dspy.BaseLM")
        if meter is None:
            raise ValueError("a call budget meter is required")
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
    ) -> Response | list[Any]:
        if cache:
            raise ValueError("the metered language model forbids response caching")
        self._meter.admit_call()
        result = self._inner(prompt, cache=False, rollout_id=rollout_id, **options)
        input_tokens, output_tokens = _usage_pair(getattr(result, "usage", None))
        self._meter.charge_usage(input_tokens=input_tokens, output_tokens=output_tokens)
        return result


def metered_language_model(inner: dspy.BaseLM, meter: CallBudgetMeter) -> MeteredLanguageModel:
    """Wrap an injected language model so every optimizer call is charged before admission."""
    return MeteredLanguageModel(inner, meter)
