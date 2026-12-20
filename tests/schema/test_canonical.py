"""Canonical bytes, digests, and strict-input regressions for ATS Core v1."""

from __future__ import annotations

import hashlib
import json
import math
from decimal import Decimal
from fractions import Fraction

import pytest

from adversarial_testing.schema import (
    CANONICAL_SEPARATORS,
    canonical_bytes,
    canonical_digest,
    canonical_text,
    to_canonical_value,
)

DIGEST_A = "a" * 64


def test_canonical_bytes_are_sorted_compact_utf8() -> None:
    value = {"b": 1, "a": {"d": [1, 2], "c": None}}
    assert canonical_bytes(value) == b'{"a":{"c":null,"d":[1,2]},"b":1}'
    assert CANONICAL_SEPARATORS == (",", ":")


def test_canonical_bytes_preserve_unicode_without_escaping() -> None:
    value = {"note": "café-日本-🙂"}
    encoded = canonical_bytes(value)
    assert "café-日本-🙂".encode() in encoded
    assert b"\\u" not in encoded
    assert json.loads(encoded.decode("utf-8")) == value


def test_canonical_text_and_bytes_agree() -> None:
    value = {"z": [1, {"y": "ü"}], "a": True}
    assert canonical_text(value).encode("utf-8") == canonical_bytes(value)


def test_digest_is_lowercase_sha256_of_exact_canonical_bytes() -> None:
    value = {"campaign_id": "camp-001", "seed": 7}
    expected = hashlib.sha256(canonical_bytes(value)).hexdigest()
    digest = canonical_digest(value)
    assert digest == expected
    assert digest == digest.lower()
    assert len(digest) == 64
    assert all(char in "0123456789abcdef" for char in digest)


def test_digest_is_independent_of_mapping_insertion_order() -> None:
    first = canonical_digest({"a": 1, "b": {"x": 1, "y": 2}, "c": [1, 2]})
    second = canonical_digest({"c": [1, 2], "b": {"y": 2, "x": 1}, "a": 1})
    assert first == second


def test_key_order_does_not_change_bytes_of_nested_objects() -> None:
    assert canonical_bytes({"a": {"p": 1, "q": 2}}) == canonical_bytes({"a": {"q": 2, "p": 1}})


def test_array_order_is_preserved_and_changes_the_digest() -> None:
    assert canonical_bytes([1, 2, 3]) == b"[1,2,3]"
    assert canonical_digest([1, 2]) != canonical_digest([2, 1])


def test_non_finite_floats_are_rejected() -> None:
    for bad in (math.inf, -math.inf, math.nan):
        with pytest.raises(ValueError, match="non-finite"):
            canonical_bytes({"value": bad})
        with pytest.raises(ValueError, match="non-finite"):
            canonical_digest([bad])


def test_non_string_mapping_keys_are_rejected_not_stringified() -> None:
    with pytest.raises(TypeError, match="keys must be strings"):
        canonical_bytes({1: "one"})
    with pytest.raises(TypeError, match="keys must be strings"):
        canonical_digest({(1, 2): "pair"})
    with pytest.raises(TypeError, match="keys must be strings"):
        canonical_bytes({True: "bool-key"})


def test_sets_have_no_canonical_order() -> None:
    with pytest.raises(TypeError, match="sets have no canonical order"):
        canonical_bytes({1, 2, 3})
    with pytest.raises(TypeError, match="sets have no canonical order"):
        canonical_digest(frozenset({"a"}))


@pytest.mark.parametrize("value", [Decimal("1.5"), Fraction(1, 3), object(), b"bytes"])
def test_unsupported_types_are_rejected(value: object) -> None:
    with pytest.raises(TypeError, match="not canonically encodable"):
        canonical_bytes(value)


def test_json_dumps_cannot_silently_emit_non_finite_literals() -> None:
    with pytest.raises(ValueError):
        json.dumps({"value": math.inf}, allow_nan=False)
    with pytest.raises(ValueError, match="non-finite"):
        canonical_bytes([math.nan])


def test_integers_and_bools_stay_distinct_types() -> None:
    assert canonical_bytes(True) == b"true"
    assert canonical_bytes(1) == b"1"
    assert canonical_digest(True) != canonical_digest(1)


def test_enum_and_to_canonical_objects_project() -> None:
    from adversarial_testing.campaign import StopReason

    assert to_canonical_value(StopReason.WORK_COMPLETE) == "work_complete"
    assert canonical_bytes({"reason": StopReason.NONE}) == b'{"reason":"none"}'

    class Projection:
        def to_canonical(self) -> dict[str, int]:
            return {"b": 2, "a": 1}

    assert canonical_bytes(Projection()) == b'{"a":1,"b":2}'


def test_tuples_project_to_arrays() -> None:
    assert canonical_bytes((1, (2, 3))) == b"[1,[2,3]]"


@pytest.mark.parametrize(
    "value",
    [
        {"campaign_id": "camp-001", "payload": [["a", 1], ["b", [1, 2]]], "seed": 7},
        {"note": "caf\u00e9-\u65e5\u672c-\U0001f642", "nested": {"deep": [None, True, False]}},
        {"threshold": -0.5, "big": 18446744073709551615, "neg": -9223372036854775808},
        {"empty-object": {}, "empty-array": [], "empty-string": ""},
        [[["z", 1], ["a", 2]], "order-matters"],
        "scalar",
        0,
        None,
        True,
    ],
    ids=["record", "unicode", "numbers", "empties", "arrays", "string", "zero", "null", "bool"],
)
def test_digest_matches_integrated_kernel_canonicalization(value: object) -> None:
    from adversarial_testing.campaign import canonical_bytes as kernel_bytes
    from adversarial_testing.campaign import canonical_digest as kernel_digest

    assert canonical_bytes(value) == kernel_bytes(value)
    assert canonical_digest(value) == kernel_digest(value)
