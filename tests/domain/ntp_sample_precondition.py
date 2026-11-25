# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the host NTP sample precondition of the clock tests

"""Wait, within a stated deadline, for a usable host NTP sample before the clock tests use one.

The native clock tests take the host's actual ``systemd-timesyncd`` reply. When its last
exchange is unusable, every clock-sourced case is refused as unavailable until the next
exchange, which can be one poll interval away. This precondition reads the actual reply once
per test process, waits for a usable one until a deadline the session states, and otherwise
ends the session once with the reply's fields, instead of letting every case fail alone.

The deadline is 120 seconds unless ``EMT_NTP_SAMPLE_DEADLINE_SECONDS`` sets another one
explicitly; it is never inferred from the host. A reply is usable when it satisfies every
host-state condition the toolkit's timesyncd estimate applies to it.
"""

import functools
import math
import os
import subprocess
import time
from collections.abc import Callable, Mapping

import pytest

REPLY_COMMAND = (
    "busctl",
    "--system",
    "get-property",
    "org.freedesktop.timesync1",
    "/org/freedesktop/timesync1",
    "org.freedesktop.timesync1.Manager",
)
DEFAULT_DEADLINE_SECONDS = 120.0
DEADLINE_VARIABLE = "EMT_NTP_SAMPLE_DEADLINE_SECONDS"
_ERA0_END_US = 2_085_978_496_000_000
_SHORT_UNSIGNED_MAX_US = 65_535_999_984
_SHORT_SIGNED_NEGATIVE_US = 32_768_000_000


def ntp_reply_problem(reply: bytes) -> str | None:
    """Return why a timesyncd ``NTPMessage`` reply is unusable, or None when it is usable.

    Parameters
    ----------
    reply : bytes
        Whole ``busctl get-property … NTPMessage`` output.

    Returns
    -------
    str or None
        The first failing condition with the reply's leap, stratum, ignored flag and packet
        count, or None when every condition holds.
    """
    tokens = reply.decode("ascii", errors="replace").removesuffix("\n").split(" ")
    if len(tokens) != 20 or tokens[0] != "(uuuuittayttttbtt)" or tokens[8] != "4":
        return "the reply is not a timesyncd NTPMessage"
    leap, version, mode, stratum = (int(token) for token in tokens[1:5])
    root_delay, root_dispersion = int(tokens[6]), int(tokens[7])
    coordinates = [int(token) for token in tokens[13:17]]
    ignored, packets = tokens[17], int(tokens[18])
    conditions = (
        (leap <= 2, "the leap indicator reports an unsynchronised clock"),
        (version in (3, 4) and mode == 4, "the reply is not an NTP v3 or v4 server reply"),
        (1 <= stratum < 16, "the stratum is outside 1 to 15"),
        (ignored == "false", "timesyncd ignored the last exchange"),
        (packets > 0, "no packet has been received"),
        (root_delay < _SHORT_SIGNED_NEGATIVE_US, "the root delay is a negative encoding"),
        (root_dispersion <= _SHORT_UNSIGNED_MAX_US, "the root dispersion exceeds its encoding"),
        (
            all(0 <= value < _ERA0_END_US for value in coordinates),
            "a timestamp is outside the unambiguous era",
        ),
    )
    for holds, problem in conditions:
        if not holds:
            return (
                f"{problem} (leap {leap}, stratum {stratum}, ignored {ignored}, packets {packets})"
            )
    return None


def deadline_seconds(environment: Mapping[str, str]) -> float:
    """Return the stated deadline, from the explicit variable or the default.

    Parameters
    ----------
    environment : Mapping
        The process environment.

    Returns
    -------
    float
        The deadline in seconds.

    Raises
    ------
    ValueError
        The variable is set but is not a finite non-negative number of seconds.
    """
    text = environment.get(DEADLINE_VARIABLE)
    if text is None:
        return DEFAULT_DEADLINE_SECONDS
    value = float(text)
    if not math.isfinite(value) or value < 0:
        raise ValueError(DEADLINE_VARIABLE + " must be a finite non-negative number of seconds.")
    return value


def await_usable_reply(
    read: Callable[[], bytes],
    *,
    deadline_seconds: float,
    interval_seconds: float,
    poll_interval_us: int,
) -> bytes:
    """Return the first usable reply ``read`` gives before the deadline, or end the session.

    Parameters
    ----------
    read : Callable
        Returns one whole reply per call.
    deadline_seconds : float
        How long to wait for a usable reply.
    interval_seconds : float
        Pause between two reads.
    poll_interval_us : int
        The host's timesyncd poll interval, named in the diagnosis.

    Returns
    -------
    bytes
        The usable reply.

    Raises
    ------
    pytest.exit.Exception
        No usable reply arrived before the deadline; status 3, with the last reply's fields,
        the sample's age and whether the poll interval exceeds the deadline.
    """
    end = time.monotonic() + deadline_seconds
    while True:
        reply = read()
        problem = ntp_reply_problem(reply)
        if problem is None:
            return reply
        if time.monotonic() >= end:
            tokens = reply.decode("ascii", errors="replace").split(" ")
            age = time.clock_gettime_ns(time.CLOCK_REALTIME) // 1000 - int(tokens[16])
            poll = poll_interval_us / 1_000_000
            beyond = " exceeds" if poll > deadline_seconds else " is within"
            raise pytest.exit.Exception(
                f"No usable host NTP sample within {deadline_seconds:g} s: {problem}; the "
                f"sample is {age / 1_000_000:.0f} s old and the {poll:g} s poll interval"
                f"{beyond} the deadline. Set {DEADLINE_VARIABLE} to wait longer.",
                returncode=3,
            )
        time.sleep(interval_seconds)


def _property(name: str) -> bytes:
    """Read one timesyncd manager property through the real ``busctl``.

    Parameters
    ----------
    name : str
        The property name.

    Returns
    -------
    bytes
        Its whole output.
    """
    result = subprocess.run([*REPLY_COMMAND, name], capture_output=True, check=True, timeout=10)
    return result.stdout


@functools.cache
def usable_host_sample() -> bytes:
    """Wait once per process for a usable actual host reply, under the stated deadline.

    Returns
    -------
    bytes
        The first usable actual reply.
    """
    poll = int(_property("PollIntervalUSec").decode("ascii").split()[1])
    return await_usable_reply(
        functools.partial(_property, "NTPMessage"),
        deadline_seconds=deadline_seconds(os.environ),
        interval_seconds=5.0,
        poll_interval_us=poll,
    )
