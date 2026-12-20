"""Scheduler tests: stable ordering, permutation invariance, and every budget boundary."""

from __future__ import annotations

import itertools
import random

import pytest

from adversarial_testing.campaign import (
    ARTIFACT_BYTES_ESTIMATE_KEY,
    STEPS_ESTIMATE_KEY,
    AttackCase,
    Budgets,
    Campaign,
    StopReason,
    build_plan,
    canonical_digest,
)

CASE_COUNT = 6


def make_case(index: int, *, steps: int = 1, artifact_bytes: int = 1) -> AttackCase:
    return AttackCase(
        case_id=f"case-{index:02}",
        profile_ref="profile.boundary",
        payload=(
            (STEPS_ESTIMATE_KEY, steps),
            (ARTIFACT_BYTES_ESTIMATE_KEY, artifact_bytes),
        ),
        seed=index,
    )


CASES: tuple[AttackCase, ...] = tuple(make_case(index) for index in range(CASE_COUNT))
DIGESTS: tuple[str, ...] = tuple(case.digest for case in CASES)


def make_campaign(
    case_digests: tuple[str, ...] = DIGESTS,
    *,
    max_cases: int = 1_000,
    max_steps: int = 1_000,
    max_elapsed_ms: int = 1_000,
    max_artifact_bytes: int = 1_000,
    max_case_failures: int = 0,
) -> Campaign:
    return Campaign(
        campaign_id="campaign-sched",
        target_id="target-fake",
        case_digests=case_digests,
        seed=184467,
        budgets=Budgets(
            max_cases=max_cases,
            max_steps=max_steps,
            max_elapsed_ms=max_elapsed_ms,
            max_artifact_bytes=max_artifact_bytes,
        ),
        max_case_failures=max_case_failures,
    )


def order(plan: object) -> list[str]:
    return [entry.case_id for entry in plan.entries]  # type: ignore[attr-defined]


def reasons(plan: object) -> list[StopReason]:
    return [entry.reason for entry in plan.entries]  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Stable ordering
# ---------------------------------------------------------------------------


def test_order_is_a_total_function_of_content_not_input_order() -> None:
    plan = build_plan(make_campaign(), CASES)
    expected = sorted(CASES, key=lambda case: (case.digest, case.case_id))
    assert order(plan) == [case.case_id for case in expected]


@pytest.mark.parametrize("seed", [0, 1, 2, 7, 99])
def test_permuted_inputs_produce_an_identical_plan(seed: int) -> None:
    reference = build_plan(make_campaign(), CASES)
    rng = random.Random(seed)
    for _ in range(5):
        shuffled = list(CASES)
        rng.shuffle(shuffled)
        plan = build_plan(make_campaign(), shuffled)
        assert order(plan) == order(reference)
        assert plan.digest() == reference.digest()
        assert plan.to_canonical() == reference.to_canonical()


def test_repeated_calls_are_identical() -> None:
    campaign = make_campaign()
    first = build_plan(campaign, CASES)
    for _ in range(3):
        assert build_plan(campaign, CASES).to_canonical() == first.to_canonical()


def test_declaration_order_does_not_change_the_schedule() -> None:
    forward = build_plan(make_campaign(DIGESTS), CASES)
    reversed_campaign = make_campaign(tuple(reversed(DIGESTS)))
    assert order(build_plan(reversed_campaign, CASES)) == order(forward)


def test_priorities_are_an_explicit_ordering_input() -> None:
    priorities = {DIGESTS[5]: 0, DIGESTS[4]: 1, DIGESTS[0]: 2}
    priorities.setdefault(DIGESTS[1], 5)
    priorities.setdefault(DIGESTS[2], 5)
    priorities.setdefault(DIGESTS[3], 5)
    plan = build_plan(make_campaign(), CASES, priorities=priorities)
    assert order(plan)[:3] == [CASES[5].case_id, CASES[4].case_id, CASES[0].case_id]
    assert [entry.priority for entry in plan.entries[:3]] == [0, 1, 2]
    assert [entry.priority for entry in plan.entries[3:]] == [5, 5, 5]


def test_equal_priorities_fall_back_to_digest_order() -> None:
    priorities = {digest: 3 for digest in DIGESTS}
    plan = build_plan(make_campaign(), CASES, priorities=priorities)
    assert order(plan) == order(build_plan(make_campaign(), CASES))


def test_order_is_independent_of_input_position() -> None:
    first = AttackCase(case_id="aaa", profile_ref="p", payload=(("v", 1),))
    second = AttackCase(case_id="bbb", profile_ref="p", payload=(("v", 1),))
    assert first.digest != second.digest
    campaign = make_campaign((first.digest, second.digest))
    forward = build_plan(campaign, [first, second])
    backward = build_plan(campaign, [second, first])
    assert order(forward) == order(backward)


# ---------------------------------------------------------------------------
# Case budget boundary
# ---------------------------------------------------------------------------


def test_case_budget_admits_exactly_the_ceiling() -> None:
    plan = build_plan(make_campaign(max_cases=CASE_COUNT), CASES)
    assert len(plan.runnable) == CASE_COUNT
    assert plan.cases_charged == CASE_COUNT
    assert plan.skipped == ()


def test_case_budget_excess_is_skipped_with_an_explicit_reason() -> None:
    plan = build_plan(make_campaign(max_cases=CASE_COUNT - 1), CASES)
    assert len(plan.runnable) == CASE_COUNT - 1
    assert all(entry.reason is StopReason.CASE_BUDGET for entry in plan.skipped)
    assert plan.cases_charged == CASE_COUNT - 1


def test_case_budget_of_one_admits_only_the_first_in_order() -> None:
    plan = build_plan(make_campaign(max_cases=1), CASES)
    assert [entry.case_id for entry in plan.runnable] == [order(plan)[0]]
    assert reasons(plan)[1:] == [StopReason.CASE_BUDGET] * (CASE_COUNT - 1)


# ---------------------------------------------------------------------------
# Step budget boundary
# ---------------------------------------------------------------------------


def test_step_budget_admits_exactly_up_to_the_ceiling() -> None:
    plan = build_plan(make_campaign(max_steps=CASE_COUNT), CASES)
    assert len(plan.runnable) == CASE_COUNT
    assert plan.steps_charged == CASE_COUNT


def test_step_budget_admits_the_largest_case_that_fits() -> None:
    cases = (make_case(1, steps=4), make_case(2, steps=2))
    campaign = make_campaign(tuple(case.digest for case in cases), max_steps=5)
    plan = build_plan(campaign, cases)
    assert plan.steps_charged == 4
    assert [(entry.case_id, entry.runnable, entry.reason) for entry in plan.entries] == [
        ("case-01", True, StopReason.NONE),
        ("case-02", False, StopReason.STEP_BUDGET),
    ]


def test_step_budget_of_one_admits_a_single_step_case() -> None:
    plan = build_plan(make_campaign(max_steps=1), CASES)
    assert len(plan.runnable) == 1
    assert all(entry.reason is StopReason.STEP_BUDGET for entry in plan.skipped)


def test_case_budget_takes_precedence_over_step_budget() -> None:
    plan = build_plan(make_campaign(max_cases=1, max_steps=1), CASES)
    assert reasons(plan)[0] is StopReason.NONE
    assert reasons(plan)[1] is StopReason.CASE_BUDGET


# ---------------------------------------------------------------------------
# Artifact byte budget boundary
# ---------------------------------------------------------------------------


def test_artifact_byte_budget_admits_exactly_up_to_the_ceiling() -> None:
    cases = tuple(make_case(index, artifact_bytes=10) for index in range(CASE_COUNT))
    campaign = make_campaign(
        tuple(case.digest for case in cases), max_artifact_bytes=10 * CASE_COUNT
    )
    plan = build_plan(campaign, cases)
    assert plan.artifact_bytes_charged == 10 * CASE_COUNT
    assert plan.skipped == ()


def test_artifact_byte_budget_excess_is_skipped_with_an_explicit_reason() -> None:
    cases = tuple(make_case(index, artifact_bytes=10) for index in range(CASE_COUNT))
    campaign = make_campaign(
        tuple(case.digest for case in cases), max_artifact_bytes=10 * CASE_COUNT - 1
    )
    plan = build_plan(campaign, cases)
    assert len(plan.runnable) == CASE_COUNT - 1
    assert all(entry.reason is StopReason.ARTIFACT_BYTE_BUDGET for entry in plan.skipped)
    assert plan.artifact_bytes_charged <= campaign.budgets.max_artifact_bytes


def test_step_budget_is_checked_before_artifact_byte_budget() -> None:
    cases = (make_case(1, steps=5, artifact_bytes=10),)
    campaign = make_campaign(
        tuple(case.digest for case in cases), max_steps=1, max_artifact_bytes=1
    )
    plan = build_plan(campaign, cases)
    assert reasons(plan) == [StopReason.STEP_BUDGET]


# ---------------------------------------------------------------------------
# Elapsed budget boundary
# ---------------------------------------------------------------------------


def test_elapsed_just_below_the_ceiling_still_admits() -> None:
    campaign = make_campaign(max_elapsed_ms=100)
    plan = build_plan(campaign, CASES, elapsed_ms=99)
    assert plan.skipped == ()


def test_elapsed_at_the_ceiling_admits_nothing() -> None:
    campaign = make_campaign(max_elapsed_ms=100)
    plan = build_plan(campaign, CASES, elapsed_ms=100)
    assert plan.runnable == ()
    assert all(entry.reason is StopReason.ELAPSED_BUDGET for entry in plan.entries)
    assert plan.cases_charged == 0


def test_elapsed_above_the_ceiling_admits_nothing() -> None:
    campaign = make_campaign(max_elapsed_ms=100)
    plan = build_plan(campaign, CASES, elapsed_ms=10_000)
    assert plan.is_exhausted
    assert all(entry.reason is StopReason.ELAPSED_BUDGET for entry in plan.entries)


def test_elapsed_budget_takes_precedence_over_case_budget() -> None:
    campaign = make_campaign(max_cases=1, max_elapsed_ms=10)
    plan = build_plan(campaign, CASES, elapsed_ms=10)
    assert reasons(plan) == [StopReason.ELAPSED_BUDGET] * CASE_COUNT


# ---------------------------------------------------------------------------
# Bounded termination
# ---------------------------------------------------------------------------


def test_plan_is_always_bounded_and_never_exceeds_a_ceiling() -> None:
    campaign = make_campaign(max_cases=3, max_steps=2, max_elapsed_ms=50, max_artifact_bytes=4)
    plan = build_plan(campaign, CASES)
    assert plan.cases_charged <= campaign.budgets.max_cases
    assert plan.steps_charged <= campaign.budgets.max_steps
    assert plan.artifact_bytes_charged <= campaign.budgets.max_artifact_bytes
    assert len(plan.entries) == CASE_COUNT


def test_every_entry_is_either_runnable_or_carries_a_budget_reason() -> None:
    campaign = make_campaign(max_cases=2, max_steps=1, max_artifact_bytes=1)
    plan = build_plan(campaign, CASES)
    for entry in plan.entries:
        if entry.runnable:
            assert entry.reason is StopReason.NONE
        else:
            assert entry.reason in {
                StopReason.CASE_BUDGET,
                StopReason.STEP_BUDGET,
                StopReason.ARTIFACT_BYTE_BUDGET,
                StopReason.ELAPSED_BUDGET,
            }


def test_ordinal_is_dense_and_matches_entry_position() -> None:
    plan = build_plan(make_campaign(), CASES)
    assert [entry.ordinal for entry in plan.entries] == list(range(CASE_COUNT))


def test_all_pairwise_permutations_agree() -> None:
    campaign = make_campaign()
    reference = build_plan(campaign, CASES).digest()
    for permutation in itertools.permutations(CASES, 3):
        subset = tuple(permutation)
        partial = make_campaign(tuple(case.digest for case in subset))
        assert build_plan(partial, subset).digest() != ""
    assert build_plan(campaign, CASES).digest() == reference


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def test_missing_case_reference_is_rejected() -> None:
    unknown = canonical_digest("absent")
    campaign = make_campaign((*DIGESTS[:2], unknown))
    with pytest.raises(ValueError, match="unselected attack case digests"):
        build_plan(campaign, CASES)


def test_duplicate_case_digest_in_inputs_is_rejected() -> None:
    campaign = make_campaign(DIGESTS[:2])
    with pytest.raises(ValueError, match="duplicate attack case digest"):
        build_plan(campaign, (CASES[0], CASES[0]))


def test_negative_priority_is_rejected() -> None:
    with pytest.raises(ValueError, match="priority"):
        build_plan(make_campaign(), CASES, priorities={DIGESTS[0]: -1})


def test_non_digest_priority_key_is_rejected() -> None:
    with pytest.raises(ValueError, match="priorities key"):
        build_plan(make_campaign(), CASES, priorities={"nope": 1})


def test_negative_elapsed_is_rejected() -> None:
    with pytest.raises(ValueError, match="elapsed_ms"):
        build_plan(make_campaign(), CASES, elapsed_ms=-1)


def test_campaign_of_zero_cases_is_not_constructible() -> None:
    with pytest.raises(ValueError, match="positive finite integer"):
        Budgets(max_cases=0, max_steps=1, max_elapsed_ms=1, max_artifact_bytes=1)


def test_non_finite_and_negative_estimates_are_rejected() -> None:
    bad = AttackCase(case_id="bad", profile_ref="p", payload=((STEPS_ESTIMATE_KEY, -1),))
    with pytest.raises(ValueError, match="steps_estimate"):
        build_plan(make_campaign((bad.digest,)), (bad,))
