# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — tests of the host NTP sample precondition

"""Pin the recorded NTP replies, and check the precondition against them and the real host.

The usable reply below is real: ``busctl --system get-property org.freedesktop.timesync1
/org/freedesktop/timesync1 org.freedesktop.timesync1.Manager NTPMessage`` on a Linux x86_64
host running systemd 255 (255.4-1ubuntu8.18), captured at 2026-11-25T01:26:32Z (``date -u``).
Each unusable variant replaces exactly one of its space-separated tokens: the ignored flag
(token 17) by ``true``, the leap indicator (token 1) by ``3``, the stratum (token 4) by
``16``, or the packet count (token 18) by ``0``. Every reply is pinned by its SHA-256. The
precondition must refuse exactly the replies the toolkit's own timesyncd estimate refuses.
"""

import hashlib

import pytest
from tests.domain.ntp_sample_precondition import (
    DEFAULT_DEADLINE_SECONDS,
    await_usable_reply,
    deadline_seconds,
    ntp_reply_problem,
    usable_host_sample,
)
from tests.domain.test_signed_sealing_sources import _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture

from evidence_manifest_toolkit import InputRefused, reference_bytes
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._clock_bounds import AdditionalNtpBounds
from evidence_manifest_toolkit._timesyncd_estimate import derive_timesyncd_estimate
from evidence_manifest_toolkit._timesyncd_message import parse_timesyncd_message

_USABLE = (
    b"(uuuuittayttttbtt) 0 4 4 2 -25 7064 503 4 29 88 99 4 1795569897727824 "
    b"1795569897761392 1795569897761403 1795569897771786 false 651 7589\n"
)
_POLL_INTERVAL_US = 2_048_000_000


def _variant(index: int, token: str) -> bytes:
    """Return the usable reply with one space-separated token replaced.

    Parameters
    ----------
    index : int
        The token's position.
    token : str
        Its replacement.

    Returns
    -------
    bytes
        The derived reply.
    """
    tokens = _USABLE.decode("ascii").removesuffix("\n").split(" ")
    tokens[index] = token
    return (" ".join(tokens) + "\n").encode("ascii")


_REPLIES = {
    "usable": (
        _USABLE,
        "6cf9729065a36fb5f0e8d9cbaa548bc87a471d1f3bf621416ad5d6383e077086",
    ),
    "ignored": (
        _variant(17, "true"),
        "9e8e028dc93ba731f3e4cd0354fde48ca45a889a1b245ff48ac981966a5c09e8",
    ),
    "leap-unsynchronised": (
        _variant(1, "3"),
        "ad0bd8ac1626c11cd0b42988ac27c5ca49c9d1d53bfff5cce464765fe07d59d8",
    ),
    "stratum-16": (
        _variant(4, "16"),
        "ca8ed1457e96f138c110d9918a75b38092fd44263aacd61601f2016d4f06931e",
    ),
    "no-packets": (
        _variant(18, "0"),
        "f95c1a596befb074a1bcd0ff53518e5dd4646f2c60ba5b0438ab27abfda0988a",
    ),
}


@pytest.mark.parametrize("name", sorted(_REPLIES))
def test_each_recorded_reply_is_pinned(name: str) -> None:
    """Every recorded reply has its pinned SHA-256.

    Parameters
    ----------
    name : str
        The recorded reply.
    """
    reply, digest = _REPLIES[name]
    assert hashlib.sha256(reply).hexdigest() == digest


@pytest.mark.parametrize(
    ("name", "problem"),
    (
        ("usable", None),
        ("ignored", "timesyncd ignored the last exchange"),
        ("leap-unsynchronised", "the leap indicator reports an unsynchronised clock"),
        ("stratum-16", "the stratum is outside 1 to 15"),
        ("no-packets", "no packet has been received"),
    ),
)
def test_the_precondition_names_why_a_reply_is_unusable(name: str, problem: str | None) -> None:
    """Each unusable recorded reply is named by its failing condition and its fields.

    Parameters
    ----------
    name : str
        The recorded reply.
    problem : str or None
        Expected condition, None for the usable reply.
    """
    found = ntp_reply_problem(_REPLIES[name][0])
    if problem is None:
        assert found is None
    else:
        assert found is not None and found.startswith(problem + " (leap ")


def test_a_reply_of_another_shape_is_unusable() -> None:
    """Output that is no NTPMessage reply is unusable."""
    assert ntp_reply_problem(b"(t) 2048000000\n") == "the reply is not a timesyncd NTPMessage"


@pytest.mark.parametrize("name", sorted(_REPLIES))
def test_the_precondition_agrees_with_the_timesyncd_estimate(fixture: _Fixture, name: str) -> None:
    """The precondition refuses exactly the recorded replies the toolkit's estimate refuses.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, for their limits.
    name : str
        The recorded reply.
    """
    reply = _REPLIES[name][0]
    reference = reference_bytes(
        reply,
        media_type="text/plain",
        digest_basis="raw_bytes",
        schema_id=None,
        limits=fixture.limits,
    )
    message = parse_timesyncd_message(
        reply,
        reference=reference,
        budget=ReferenceBudget(fixture.limits),
        subject=reference.digest,
        pointer="/clock",
    )
    additional = AdditionalNtpBounds(6_000, 0, 0, reference, reference, reference)
    try:
        derive_timesyncd_estimate(
            message,
            mapping_rule_ref=reference,
            additional=additional,
            subject=reference.digest,
            pointer="/clock",
        )
    except InputRefused as refused:
        assert refused.reason.code == "policy_unavailable"
        estimate_refuses = True
    else:
        estimate_refuses = False
    assert estimate_refuses == (ntp_reply_problem(reply) is not None)


def test_the_waiter_returns_the_first_usable_reply() -> None:
    """After an ignored exchange, the waiter returns the next usable reply."""
    replies = iter([_REPLIES["ignored"][0], _USABLE])
    reply = await_usable_reply(
        lambda: next(replies),
        deadline_seconds=60.0,
        interval_seconds=0.0,
        poll_interval_us=_POLL_INTERVAL_US,
    )
    assert reply == _USABLE


def test_the_waiter_ends_the_session_once_with_the_fields() -> None:
    """Without a usable reply by the deadline, the session ends with status 3 and the fields."""
    replies = iter([_REPLIES["ignored"][0]])
    with pytest.raises(pytest.exit.Exception) as ended:
        await_usable_reply(
            lambda: next(replies),
            deadline_seconds=0.0,
            interval_seconds=0.0,
            poll_interval_us=_POLL_INTERVAL_US,
        )
    assert ended.value.returncode == 3
    message = str(ended.value)
    assert "timesyncd ignored the last exchange (leap 0, stratum 2, ignored true" in message
    assert "the 2048 s poll interval exceeds the deadline" in message


@pytest.mark.parametrize(
    ("environment", "expected"),
    (({}, DEFAULT_DEADLINE_SECONDS), ({"EMT_NTP_SAMPLE_DEADLINE_SECONDS": "600"}, 600.0)),
)
def test_the_deadline_is_stated_or_default(environment: dict[str, str], expected: float) -> None:
    """The deadline is the explicit variable's value, or 120 seconds without it.

    Parameters
    ----------
    environment : dict
        The process environment.
    expected : float
        Expected deadline.
    """
    assert deadline_seconds(environment) == expected


@pytest.mark.parametrize("text", ("-1", "inf", "nan"))
def test_an_invalid_deadline_is_refused(text: str) -> None:
    """A negative or non-finite deadline is refused.

    Parameters
    ----------
    text : str
        The variable's value.
    """
    with pytest.raises(ValueError, match="finite non-negative"):
        deadline_seconds({"EMT_NTP_SAMPLE_DEADLINE_SECONDS": text})


def test_the_actual_host_sample_is_usable() -> None:
    """The real host path returns a reply the precondition finds usable."""
    assert ntp_reply_problem(usable_host_sample()) is None
