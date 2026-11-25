# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — timesyncd replies the clock source refuses

"""Refuse a timesyncd reply that is malformed, out of range or not the declared bytes.

Each case derives one reply from the real recorded reply of the precondition tests by one
documented edit and passes it to the toolkit's timesyncd parser and estimate. A reply that is
not ASCII, has another shape or ignored flag, writes an integer with a leading zero, exceeds
a field's wire width or carries a timestamp beyond the unambiguous era is refused as the
evaluation-time qualification being unavailable. Bytes that differ from their declared
reference keep the reference's own mismatch. The test precondition refuses exactly the recorded
replies, from both modules, that the parser and the estimate refuse.
"""

import dataclasses

import pytest
from tests.domain.ntp_sample_precondition import ntp_reply_problem
from tests.domain.test_ntp_sample_precondition import _REPLIES, _USABLE, _variant
from tests.domain.test_signed_sealing_sources import _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture

from evidence_manifest_toolkit import BlobRef, InputRefused, reference_bytes
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._clock_bounds import AdditionalNtpBounds
from evidence_manifest_toolkit._timesyncd_estimate import derive_timesyncd_estimate
from evidence_manifest_toolkit._timesyncd_message import parse_timesyncd_message


def _reference(fixture: _Fixture, reply: bytes) -> BlobRef:
    """Return the raw-bytes reference of one reply.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, for their limits.
    reply : bytes
        The reply.

    Returns
    -------
    BlobRef
        Its reference.
    """
    return reference_bytes(
        reply,
        media_type="text/plain",
        digest_basis="raw_bytes",
        schema_id=None,
        limits=fixture.limits,
    )


def _estimate(fixture: _Fixture, reply: bytes, reference: BlobRef) -> None:
    """Parse one reply under its reference and derive its estimate.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, for their limits.
    reply : bytes
        The reply.
    reference : BlobRef
        Its declared reference.
    """
    message = parse_timesyncd_message(
        reply,
        reference=reference,
        budget=ReferenceBudget(fixture.limits),
        subject=reference.digest,
        pointer="/clock",
    )
    derive_timesyncd_estimate(
        message,
        mapping_rule_ref=reference,
        additional=AdditionalNtpBounds(6_000, 0, 0, reference, reference, reference),
        subject=reference.digest,
        pointer="/clock",
    )


_EDITS = {
    "not-ascii": _USABLE.replace(b"false", b"f\xe4lse"),
    "another-shape": _USABLE.replace(b" 7589\n", b"\n"),
    "ignored-not-boolean": _variant(17, "maybe"),
    "leading-zero": _variant(6, "07064"),
    "beyond-the-wire-width": _variant(4, "4294967296"),
    "beyond-the-era": _variant(13, "2085978496000000"),
}


@pytest.mark.parametrize("case", sorted(_EDITS))
def test_a_malformed_or_out_of_range_reply_is_unavailable(fixture: _Fixture, case: str) -> None:
    """A reply the parser or the estimate cannot map is refused as unavailable.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The edit to the recorded reply.
    """
    reply = _EDITS[case]
    with pytest.raises(InputRefused) as refused:
        _estimate(fixture, reply, _reference(fixture, reply))
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (
        "policy_unavailable",
        "/clock",
        "The required evaluation-time qualification is unavailable.",
    )


def test_bytes_that_are_not_the_declared_reply_keep_the_mismatch(fixture: _Fixture) -> None:
    """A reply whose bytes differ from its declared reference is refused as a mismatch.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    reference = dataclasses.replace(_reference(fixture, _USABLE), byte_length="1")
    with pytest.raises(InputRefused) as refused:
        _estimate(fixture, _USABLE, reference)
    assert refused.value.reason.code == "reference_mismatch"


def test_the_recorded_reply_is_estimated(fixture: _Fixture) -> None:
    """The recorded usable reply is parsed and estimated without refusal.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    _estimate(fixture, _USABLE, _reference(fixture, _USABLE))


_ALL_REPLIES = {**{name: reply for name, (reply, _) in _REPLIES.items()}, **_EDITS}


@pytest.mark.parametrize("name", sorted(_ALL_REPLIES))
def test_the_precondition_agrees_with_the_timesyncd_estimate(fixture: _Fixture, name: str) -> None:
    """The test precondition refuses exactly the recorded replies the toolkit refuses.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    name : str
        The recorded reply, from the precondition's tests or from this module.
    """
    reply = _ALL_REPLIES[name]
    try:
        _estimate(fixture, reply, _reference(fixture, reply))
    except InputRefused as refused:
        assert refused.reason.code == "policy_unavailable"
        toolkit_refuses = True
    else:
        toolkit_refuses = False
    assert toolkit_refuses == (ntp_reply_problem(reply) is not None)
