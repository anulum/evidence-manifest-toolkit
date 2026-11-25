# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — NTP exchanges the clock bounds refuse

"""Refuse an NTP exchange that the clock bounds cannot qualify.

Each reply is the recorded real reply with one field edited:
- the client's receipt placed before its transmission;
- the server's transmission placed before its receipt;
- the server holding the request longer than the client's whole round trip, a negative delay;
- the server's pair moved six seconds later;
- a precision outside the packet's signed eight-bit range.

The toolkit's own parser accepts each of these replies. Its estimate then refuses with
``policy_unavailable`` at the clock. A negative supplementary bound is refused the same way,
and the recorded reply under non-negative bounds is estimated.
"""

import pytest
from tests.domain.test_ntp_sample_precondition import _USABLE
from tests.domain.test_signed_sealing_sources import _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_timesyncd_reply_refusals import _estimate, _reference

from evidence_manifest_toolkit import InputRefused
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._clock_bounds import AdditionalNtpBounds
from evidence_manifest_toolkit._timesyncd_estimate import derive_timesyncd_estimate
from evidence_manifest_toolkit._timesyncd_message import parse_timesyncd_message

_UNAVAILABLE = "The required evaluation-time qualification is unavailable."


def _edited(edit: dict[int, int]) -> bytes:
    """Return the recorded reply with the given tokens replaced.

    Parameters
    ----------
    edit : dict of int to int
        Token positions and their new values: 5 is the precision exponent, and 13 to 16 are
        T1 to T4 in microseconds.

    Returns
    -------
    bytes
        The edited reply.
    """
    tokens = _USABLE.decode("ascii").removesuffix("\n").split(" ")
    for index, value in edit.items():
        tokens[index] = str(value)
    return (" ".join(tokens) + "\n").encode("ascii")


_TOKENS = _USABLE.decode("ascii").split()
_T1, _T2, _T3, _T4 = (int(_TOKENS[index]) for index in (13, 14, 15, 16))
_REPLIES = {
    "receipt-before-transmission": _edited({13: _T4, 16: _T1}),
    "server-transmission-before-receipt": _edited({14: _T3, 15: _T2}),
    "negative-delay": _edited({15: _T2 + (_T4 - _T1) + 1}),
    "offset-beyond-five-seconds": _edited({14: _T2 + 6_000_000, 15: _T3 + 6_000_000}),
    "precision-above-int8": _edited({5: 128}),
    "precision-below-int8": _edited({5: -129}),
}


@pytest.mark.parametrize("case", sorted(_REPLIES))
def test_an_exchange_out_of_the_bounds_is_unavailable(fixture: _Fixture, case: str) -> None:
    """Each edited exchange is refused as an unavailable clock qualification.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, for their limits.
    case : str
        The edited exchange.
    """
    reply = _REPLIES[case]
    with pytest.raises(InputRefused) as refused:
        _estimate(fixture, reply, _reference(fixture, reply))
    assert refused.value.reason.code == "policy_unavailable"
    assert refused.value.reason.pointer == "/clock"
    assert refused.value.reason.detail == _UNAVAILABLE


@pytest.mark.parametrize("negative", ["elapsed_holdover", "post_exchange_adjustment"])
def test_a_negative_supplementary_bound_is_unavailable(fixture: _Fixture, negative: str) -> None:
    """A negative holdover or post-exchange bound refuses the recorded exchange.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, for their limits.
    negative : str
        The supplementary bound given as minus one nanosecond.
    """
    reference = _reference(fixture, _USABLE)
    message = parse_timesyncd_message(
        _USABLE,
        reference=reference,
        budget=ReferenceBudget(fixture.limits),
        subject=reference.digest,
        pointer="/clock",
    )
    holdover = -1 if negative == "elapsed_holdover" else 0
    adjustment = -1 if negative == "post_exchange_adjustment" else 0
    additional = AdditionalNtpBounds(6_000, holdover, adjustment, reference, reference, reference)
    with pytest.raises(InputRefused) as refused:
        derive_timesyncd_estimate(
            message,
            mapping_rule_ref=reference,
            additional=additional,
            subject=reference.digest,
            pointer="/clock",
        )
    assert refused.value.reason.code == "policy_unavailable"
    assert refused.value.reason.detail == _UNAVAILABLE


def test_the_recorded_exchange_is_within_the_bounds(fixture: _Fixture) -> None:
    """The unedited recorded reply is estimated.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, for their limits.
    """
    _estimate(fixture, _USABLE, _reference(fixture, _USABLE))
