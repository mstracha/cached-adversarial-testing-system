"""Deterministic TCI corpus and pure mechanical oracle."""

from adversarial_testing.tci.comparison import (
    COMPARISON_VERSION,
    DEFAULT_HARD_QUALITY_METRICS,
    MAX_ARM_TRIALS,
    MAX_WORKLOAD_ITEMS,
    QUALITY_METRICS,
    RESOURCE_METRICS,
    WORKLOAD_ID,
    Arm,
    ArmSummary,
    ArmTrial,
    ComparisonDisposition,
    ComparisonError,
    ComparisonGate,
    ComparisonReport,
    ComparisonWorkload,
    PairingIncomparable,
    QualityDirection,
    ResourceUse,
    SignedRational,
    WorkloadItem,
    compare_arms,
    default_gate,
    parse_workload_bytes,
)
from adversarial_testing.tci.corpus import (
    CORPUS_ID,
    CorpusError,
    build_default_catalog,
    build_manifest,
    load_corpus_bytes,
    load_scenarios,
)
from adversarial_testing.tci.evaluation import (
    EVALUATION_VERSION,
    EvaluationTrial,
    Metric,
    RegisteredProperty,
    TCIEvaluationError,
    TCIEvaluationReport,
    evaluate_admission_trials,
)
from adversarial_testing.tci.oracles import ORACLE_ID, ORACLE_VERSION, evaluate_oracle
from adversarial_testing.tci.planning import (
    ADMISSION_VERSION,
    AdmissionRejectionCode,
    TCIAdmissionDecision,
    TCIAdmissionRecord,
    TCIAdmissionStore,
    TCIPlanningContext,
    TCIScenarioSelection,
    admit_registered_scenario,
    admit_registered_selection,
)

__all__ = [
    "ADMISSION_VERSION",
    "COMPARISON_VERSION",
    "CORPUS_ID",
    "DEFAULT_HARD_QUALITY_METRICS",
    "EVALUATION_VERSION",
    "MAX_ARM_TRIALS",
    "MAX_WORKLOAD_ITEMS",
    "ORACLE_ID",
    "ORACLE_VERSION",
    "QUALITY_METRICS",
    "RESOURCE_METRICS",
    "WORKLOAD_ID",
    "AdmissionRejectionCode",
    "Arm",
    "ArmSummary",
    "ArmTrial",
    "ComparisonDisposition",
    "ComparisonError",
    "ComparisonGate",
    "ComparisonReport",
    "ComparisonWorkload",
    "CorpusError",
    "EvaluationTrial",
    "ExperimentBudget",
    "Metric",
    "PairedRunResult",
    "PairingIncomparable",
    "QualityDirection",
    "RegisteredProperty",
    "ResourceUse",
    "SelectionArm",
    "SignedRational",
    "TCIAdmissionDecision",
    "TCIAdmissionRecord",
    "TCIAdmissionStore",
    "TCIEvaluationError",
    "TCIEvaluationReport",
    "TCIPlanningContext",
    "TCIScenarioSelection",
    "WorkloadItem",
    "admit_registered_scenario",
    "admit_registered_selection",
    "build_default_catalog",
    "build_manifest",
    "compare_arms",
    "default_gate",
    "evaluate_admission_trials",
    "evaluate_oracle",
    "inventory_from_properties",
    "load_corpus_bytes",
    "load_scenarios",
    "parse_workload_bytes",
    "run_paired_experiment",
]

# ``comparison_run`` consumes the model-side selection vocabulary, whose own module import re-enters
# this package through ``tci.planning``. Resolving those five names on first attribute access keeps
# both import orders working without weakening either boundary.
_RUNNER_NAMES = frozenset(
    {
        "ExperimentBudget",
        "PairedRunResult",
        "SelectionArm",
        "inventory_from_properties",
        "run_paired_experiment",
    }
)


def __getattr__(name: str) -> object:
    if name in _RUNNER_NAMES:
        from adversarial_testing.tci import comparison_run

        return getattr(comparison_run, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | _RUNNER_NAMES)
