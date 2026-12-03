# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — canonical number exactness and idempotence

"""Keep canonical JSON identity injective on numeric values and stable under re-reading.

A number token is admitted only when its exact decimal value equals the shortest
round-trip spelling of the binary64 value it reads as. Two numerically different
tokens can then never share canonical bytes, and the canonical output of every
admitted document is itself admitted with the same canonical bytes.
"""

import decimal
import json
from dataclasses import asdict
from decimal import Decimal
from itertools import combinations
from pathlib import Path

import pytest

from evidence_manifest_toolkit import InputRefused, Limits, canonicalize_json
from evidence_manifest_toolkit._json import acquire_document
from evidence_manifest_toolkit.offline import decode_limits

_LIMITS = Limits(
    max_json_bytes=2_000_000,
    max_blob_bytes=2_000_000,
    max_total_reference_bytes=16_777_216,
    max_reference_count=1024,
    max_graph_depth=64,
    max_json_depth=64,
)

_REFUSAL = {
    "code": "unsupported_canonical_number",
    "subject_digest": None,
    "claim_id": None,
    "pointer": None,
    "detail": "JSON input refused.",
}

# Each token reads as a binary64 value whose shortest spelling is a different number.
_INEXACT = (
    "9007199254740993",
    "-9007199254740993",
    "9007199254740993.0",
    "100000000000000000001",
    "295147905179352825856",
    "0.10000000000000000001",
    "0.1000000000000000055511151231257827021181583404541015625",
    "4.9e-324",
    "1e-400",
    "-1e-400",
    "1e-9999999999999999999",
    "1e9999999999999999999",
)

# Admitted token and its expected canonical spelling, written out by hand.
_EXACT = (
    ("0", "0"),
    ("-0", "0"),
    ("-0.0", "0"),
    ("0e999999999", "0"),
    ("1.5", "1.5"),
    ("1.50", "1.5"),
    ("1e-6", "0.000001"),
    ("0.000001", "0.000001"),
    ("5e-324", "5e-324"),
    ("9007199254740991", "9007199254740991"),
    ("9007199254740992", "9007199254740992"),
    ("9007199254740992.0", "9007199254740992"),
    ("-9007199254740992.0", "-9007199254740992"),
    ("9.007199254740992e15", "9007199254740992"),
    ("9007199254740994", "9007199254740994"),
    ("1e20", "100000000000000000000"),
    ("1E+20", "100000000000000000000"),
    ("100000000000000000000", "100000000000000000000"),
    ("295147905179352830000", "295147905179352830000"),
    ("1e23", "1e+23"),
    ("1.7976931348623157e+308", "1.7976931348623157e+308"),
)

_SOURCES = Path(__file__).parent / "fixtures" / "json-reference-source-vectors.json"


def _document(token: str) -> bytes:
    """Wrap one number token in a complete single-member object.

    Parameters
    ----------
    token : str
        Exact JSON number spelling under test.

    Returns
    -------
    bytes
        Whole UTF-8 document carrying the token unchanged.
    """
    return b'{"n":' + token.encode("ascii") + b"}"


def _admitted_canonical_sources() -> list[bytes]:
    """Return the expected canonical bytes of every admitted original source case.

    Returns
    -------
    list of bytes
        Canonical outputs the reference fixture records for admitted documents.
    """
    cases = json.loads(_SOURCES.read_text(encoding="utf-8"))["cases"]
    return [
        bytes.fromhex(case["expected_canonical_hex"])
        for case in cases
        if case["expected_code"] is None
    ]


@pytest.mark.parametrize("token", _INEXACT)
def test_inexact_number_token_is_refused(token: str) -> None:
    """Refuse a token whose value differs from its binary64 shortest spelling.

    Parameters
    ----------
    token : str
        Number spelling that would otherwise share canonical bytes with another value.
    """
    with pytest.raises(InputRefused) as caught:
        canonicalize_json(_document(token), limits=_LIMITS)
    assert asdict(caught.value.reason) == _REFUSAL


@pytest.mark.parametrize("token", _INEXACT)
def test_inexact_number_token_is_refused_by_common_acquisition(token: str) -> None:
    """Refuse the same token before any value-equality consumer can compare it.

    Parameters
    ----------
    token : str
        Number spelling that would otherwise compare equal to a different value.
    """
    with pytest.raises(InputRefused) as caught:
        acquire_document(_document(token), limits=_LIMITS)
    assert asdict(caught.value.reason) == _REFUSAL


def test_refusal_does_not_depend_on_the_caller_decimal_context() -> None:
    """Refuse an out-of-range exponent even when the caller silences decimal traps."""
    with decimal.localcontext() as context:
        context.traps[decimal.InvalidOperation] = False
        context.Emin = -1
        context.Emax = 1
        with pytest.raises(InputRefused) as caught:
            canonicalize_json(_document("1e-9999999999999999999"), limits=_LIMITS)
        assert asdict(caught.value.reason) == _REFUSAL
        assert (
            canonicalize_json(_document("1e20"), limits=_LIMITS) == b'{"n":100000000000000000000}'
        )


@pytest.mark.parametrize(("token", "canonical"), _EXACT)
def test_exact_number_token_is_admitted_and_idempotent(token: str, canonical: str) -> None:
    """Admit an exact token, emit its expected spelling and re-admit that output unchanged.

    Parameters
    ----------
    token : str
        Number spelling equal to its binary64 shortest round trip.
    canonical : str
        Hand-written RFC 8785 spelling of the same value.
    """
    first = canonicalize_json(_document(token), limits=_LIMITS)
    assert first == _document(canonical)
    assert canonicalize_json(first, limits=_LIMITS) == first


def test_admitted_tokens_share_canonical_bytes_only_when_numerically_equal() -> None:
    """Map two admitted tokens to the same canonical bytes exactly when their values agree."""
    for (left, _), (right, _) in combinations(_EXACT, 2):
        same_bytes = canonicalize_json(_document(left), limits=_LIMITS) == canonicalize_json(
            _document(right), limits=_LIMITS
        )
        assert same_bytes == (Decimal(left) == Decimal(right)), (left, right)


@pytest.mark.parametrize("canonical", _admitted_canonical_sources())
def test_admitted_source_canonical_output_is_a_fixed_point(canonical: bytes) -> None:
    """Re-admit every recorded canonical output, including published boundary numbers.

    Parameters
    ----------
    canonical : bytes
        Expected canonical bytes of one admitted original source case.
    """
    assert canonicalize_json(canonical, limits=_LIMITS) == canonical


def _limits_document(max_blob_bytes: str) -> bytes:
    """Return a configuration document whose max_blob_bytes is spelled by the given token."""
    fields = (
        "max_json_bytes",
        "max_blob_bytes",
        "max_total_reference_bytes",
        "max_reference_count",
        "max_graph_depth",
        "max_json_depth",
    )
    members = ",".join(
        f'"{name}":{max_blob_bytes if name == "max_blob_bytes" else "64"}' for name in fields
    )
    return ("{" + members + "}").encode()


def test_a_configuration_bound_above_two_to_the_53_is_refused_when_odd() -> None:
    """A configuration integer that reads back as another value is refused before the bounds are decoded."""
    with pytest.raises(InputRefused) as refused:
        decode_limits(acquire_document(_limits_document("9007199254740993"), limits=_LIMITS))
    assert refused.value.reason.code == "unsupported_canonical_number"


@pytest.mark.parametrize("token", ("9007199254740992", "9007199254740994"))
def test_a_configuration_bound_above_two_to_the_53_is_kept_exactly_when_representable(
    token: str,
) -> None:
    """An exactly representable large bound is admitted and decoded to its exact integer."""
    bounds = decode_limits(acquire_document(_limits_document(token), limits=_LIMITS))
    assert bounds.max_blob_bytes == int(token)
