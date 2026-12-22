# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — refusals of the Clock value, window and policy operations

"""Refuse Clock values and windows that have no exact mapping in the selected Clock profile.

Common UTC admits more than the Clock profile does: the year 0000, ten fractional digits and
an end of the calendar. Each operation refuses such a value, or a pair of samples, use terms
or policies that contradict each other, at the caller's own subject and pointer.
"""

from collections.abc import Callable
from dataclasses import asdict, replace
from fractions import Fraction

import pytest
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture

from evidence_manifest_toolkit import BlobRef, InputRefused
from evidence_manifest_toolkit._clock_policy import bind_clock_policies
from evidence_manifest_toolkit._clock_values import (
    ClockSample,
    civil_anniversary,
    civil_nanoseconds,
    coordinate_utc,
)
from evidence_manifest_toolkit._clock_windows import (
    ClockHandoff,
    UseErrorTerms,
    capture_interval,
    extend_interval,
    require_civil_year,
)
from evidence_manifest_toolkit._json import acquire_document

_SUBJECT = "sha256:" + "a" * 64
_POINTER = "/clock"
_ORIGIN = "1970-01-01T00:00:00Z"
_SECOND = 1_000_000_000
_RAW = BlobRef("sha256:" + "b" * 64, "1", "application/json", "raw_bytes")
_TERMS = UseErrorTerms(1, 1, 1, 1, _RAW)
_HANDOFF = ClockHandoff(3 * _SECOND, 4 * _SECOND, Fraction(_SECOND), Fraction(0), 4, _TERMS, _TERMS)


def _sample(utc_seconds: int, tick_seconds: int) -> ClockSample:
    """Return one sample with a combined error of three nanoseconds.

    Parameters
    ----------
    utc_seconds, tick_seconds : int
        Its UTC coordinate and monotonic reading in seconds.

    Returns
    -------
    ClockSample
        The sample.
    """
    return ClockSample(_ORIGIN, utc_seconds * _SECOND, tick_seconds * _SECOND, 1, 1, 1, _RAW, {})


def _assert_unavailable(operation: Callable[[], object], pointer: str = _POINTER) -> None:
    """Require the operation to refuse with the one unavailable-Clock reason.

    Parameters
    ----------
    operation : callable
        The refused operation.
    pointer : str
        Expected pointer.
    """
    with pytest.raises(InputRefused) as refused:
        operation()
    assert asdict(refused.value.reason) == {
        "code": "policy_unavailable",
        "subject_digest": _SUBJECT,
        "claim_id": None,
        "pointer": pointer,
        "detail": "The required evaluation-time qualification is unavailable.",
    }


@pytest.mark.parametrize(
    "value", ("0000-06-01T00:00:00Z", "2026-06-01T00:00:00.1234567891Z"), ids=("year-0", "digits")
)
def test_a_common_utc_value_outside_the_clock_profile_is_refused(value: str) -> None:
    """The year 0000 and a tenth fractional digit are common UTC, but have no Clock mapping.

    Parameters
    ----------
    value : str
        The UTC token.
    """
    _assert_unavailable(lambda: civil_nanoseconds(value, subject=_SUBJECT, pointer=_POINTER))


@pytest.mark.parametrize("sign", (-1, 1), ids=("before-year-1", "after-year-9999"))
def test_an_endpoint_outside_the_calendar_is_refused(sign: int) -> None:
    """An endpoint beyond either end of the Gregorian range has no UTC token.

    Parameters
    ----------
    sign : int
        Direction from the origin.
    """

    def render(value: int) -> str:
        """Render one coordinate."""
        return coordinate_utc(value, origin=_ORIGIN, subject=_SUBJECT, pointer=_POINTER)

    assert render(sign * _SECOND) in ("1969-12-31T23:59:59Z", "1970-01-01T00:00:01Z")
    _assert_unavailable(lambda: render(sign * 400_000_000_000 * _SECOND))


def test_the_last_representable_year_has_no_anniversary() -> None:
    """A validity that starts in the year 9999 cannot end one civil year later."""
    assert (
        civil_anniversary("9998-02-01T00:00:00Z", subject=_SUBJECT, pointer=_POINTER)
        == "9999-02-01T00:00:00Z"
    )
    _assert_unavailable(
        lambda: civil_anniversary("9999-02-01T00:00:00Z", subject=_SUBJECT, pointer=_POINTER)
    )


def test_a_validity_other_than_one_civil_year_is_refused() -> None:
    """The end must be the exact anniversary token of the start."""
    require_civil_year(
        "2026-02-01T00:00:00Z", "2027-02-01T00:00:00Z", subject=_SUBJECT, pointer=_POINTER
    )
    _assert_unavailable(
        lambda: require_civil_year(
            "2026-02-01T00:00:00Z", "2027-02-01T00:00:01Z", subject=_SUBJECT, pointer=_POINTER
        )
    )


@pytest.mark.parametrize(
    "after", (_sample(1, 3), _sample(5, 3)), ids=("utc-runs-backwards", "utc-outruns-the-ticks")
)
def test_samples_whose_clocks_disagree_have_no_capture_interval(after: ClockSample) -> None:
    """UTC that runs backwards, or differs from the ticks by more than the errors, is refused.

    Parameters
    ----------
    after : ClockSample
        The second sample.
    """

    def capture(second: ClockSample) -> object:
        """Return the interval from the fixed first sample to the given second one."""
        return capture_interval(
            _sample(2, 2),
            second,
            ticks_per_second=Fraction(_SECOND),
            subject=_SUBJECT,
            pointer=_POINTER,
        )

    assert capture(_sample(3, 3)) is not None
    _assert_unavailable(lambda: capture(after))


@pytest.mark.parametrize(
    "changed",
    (
        replace(_HANDOFF, entry_ticks=2 * _SECOND),
        replace(_HANDOFF, maximum_error_rate=Fraction(-1, 10)),
        replace(_HANDOFF, use_terms=replace(_TERMS, mapping_ns=-1)),
        replace(_HANDOFF, entry_terms=replace(_TERMS, adjustment_ns=-1)),
        replace(_HANDOFF, use_error_bound_ns=3),
    ),
    ids=("entry-before-use", "negative-rate", "negative-use", "negative-entry", "understated"),
)
def test_a_handoff_that_understates_its_error_is_refused(changed: ClockHandoff) -> None:
    """A reversed order, a negative rate or term, or a bound below the terms' sum is refused.

    Parameters
    ----------
    changed : ClockHandoff
        The admitted handoff with one contradiction.
    """

    def extend(handoff: ClockHandoff) -> object:
        """Extend the same capture through the given handoff."""
        captured = capture_interval(
            _sample(2, 2),
            _sample(3, 3),
            ticks_per_second=Fraction(_SECOND),
            subject=_SUBJECT,
            pointer=_POINTER,
        )
        return extend_interval(captured, _sample(3, 3), handoff, subject=_SUBJECT, pointer=_POINTER)

    assert extend(_HANDOFF) is not None
    _assert_unavailable(lambda: extend(changed))


def test_a_fixture_policy_cannot_carry_a_clock_witness(fixture: _Fixture) -> None:
    """Two readings of the fixture policy are equal, but only operational policies bind a witness.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, whose policy is the published fixture policy.
    """
    reference = _policy().policy_ref
    path = fixture.population[reference.digest + "|" + reference.digest_basis]
    document = acquire_document(path.read_bytes(), limits=fixture.limits)
    _assert_unavailable(
        lambda: bind_clock_policies(document, document, witness_reference=_RAW, subject=_SUBJECT),
        "/required_evaluation_time_qualification/clock_qualification_ref",
    )
