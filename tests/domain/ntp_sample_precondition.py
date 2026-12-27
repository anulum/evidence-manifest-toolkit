# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the host NTP sample precondition of the clock tests

"""Wait once per session, within a stated deadline, for a usable host NTP sample.

The native clock tests take the host's actual ``systemd-timesyncd`` reply. When its last
exchange is unusable, every clock-sourced case is refused as unavailable until the next
exchange, which can be one poll interval away. When a session has collected a test module
that uses the host sample, the collecting process (the xdist controller, or the only
process) reads the actual reply, waits for a usable one until a deadline the session states,
and otherwise ends the session once with status 3 and the reply's fields. Workers never end
the session themselves, because an exit raised inside an xdist worker is a crash.

The deadline is 120 seconds unless ``EMT_NTP_SAMPLE_DEADLINE_SECONDS`` sets another one
explicitly; it is never inferred from the host. A reply is usable when the toolkit's own
timesyncd parser and estimate would accept it: the same wire shape, canonical integers within
their widths, and every host-state condition.
"""

import functools
import math
import os
import re
import subprocess
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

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
_SIGNATURE = "(uuuuittayttttbtt)"
_REPLY_SECONDS = 600
"""Seconds after which a request that hangs is ended; an ordinary one takes milliseconds."""
_SAMPLE_USERS = ("test_clock_subject_sources", "self_bound_inputs", "host_sample(")
_ERA0_END_US = 2_085_978_496_000_000
_SHORT_UNSIGNED_MAX_US = 65_535_999_984
_SHORT_SIGNED_NEGATIVE_US = 32_768_000_000


def _integer_problem(index: int, token: str) -> str | None:
    """Return why one numeric reply field is not a canonical integer of its wire width.

    Parameters
    ----------
    index : int
        The field's token position; 5 is the signed precision.
    token : str
        The token.

    Returns
    -------
    str or None
        The problem, or None for a canonical in-range integer.
    """
    signed = index == 5
    width = 8 if 9 <= index <= 12 else 32 if index <= 5 else 64
    pattern = r"0|-?[1-9][0-9]*" if signed else r"0|[1-9][0-9]*"
    if len(token) > 20 or re.fullmatch(pattern, token) is None:
        return f"field {index} is not a canonical integer"
    value = int(token)
    lower = -(1 << (width - 1)) if signed else 0
    if not lower <= value < 1 << (width - 1 if signed else width):
        return f"field {index} exceeds its {width}-bit width"
    return None


def ntp_reply_problem(reply: bytes) -> str | None:
    """Return why a timesyncd ``NTPMessage`` reply is unusable, or None when it is usable.

    Parameters
    ----------
    reply : bytes
        Whole ``busctl get-property … NTPMessage`` output.

    Returns
    -------
    str or None
        The first failing condition, with the reply's leap, stratum, ignored flag and packet
        count once its fields are readable, or None when every condition holds.
    """
    try:
        text = reply.decode("ascii")
    except UnicodeDecodeError:
        return "the reply is not ASCII"
    tokens = text.removesuffix("\n").split(" ")
    if (
        len(tokens) != 20
        or tokens[0] != _SIGNATURE
        or tokens[8] != "4"
        or tokens[17] not in ("true", "false")
    ):
        return "the reply is not a timesyncd NTPMessage"
    for index in (*range(1, 8), *range(9, 17), 18, 19):
        problem = _integer_problem(index, tokens[index])
        if problem is not None:
            return problem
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


def _diagnosis(reply: bytes, problem: str, deadline: float, poll_interval_us: int) -> str:
    """Return the operator's diagnosis for a reply still unusable at the deadline.

    Parameters
    ----------
    reply : bytes
        The last reply.
    problem : str
        Why it is unusable.
    deadline : float
        The stated deadline in seconds.
    poll_interval_us : int
        The host's timesyncd poll interval.

    Returns
    -------
    str
        The diagnosis.
    """
    tokens = reply.decode("ascii", errors="replace").removesuffix("\n").split(" ")
    stamp = tokens[16] if len(tokens) == 20 and tokens[16].isdecimal() else None
    now = time.clock_gettime_ns(time.CLOCK_REALTIME) // 1000
    age = "of unknown age" if stamp is None else f"{(now - int(stamp)) / 1_000_000:.0f} s old"
    poll = poll_interval_us / 1_000_000
    relation = "exceeds" if poll > deadline else "is within"
    return (
        f"No usable host NTP sample within {deadline:g} s: {problem}; the sample is {age} and "
        f"the {poll:g} s poll interval {relation} the deadline. Set {DEADLINE_VARIABLE} to "
        "wait longer."
    )


def await_usable_reply(
    read: Callable[[], bytes],
    *,
    deadline_seconds: float,
    interval_seconds: float,
    poll_interval_us: int,
) -> bytes | str:
    """Return the first usable reply ``read`` gives before the deadline, else a diagnosis.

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
    bytes or str
        The usable reply, or the diagnosis of the last unusable one.
    """
    end = time.monotonic() + deadline_seconds
    while True:
        reply = read()
        problem = ntp_reply_problem(reply)
        if problem is None:
            return reply
        if time.monotonic() >= end:
            return _diagnosis(reply, problem, deadline_seconds, poll_interval_us)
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
    result = subprocess.run(
        [*REPLY_COMMAND, name], capture_output=True, check=True, timeout=_REPLY_SECONDS
    )
    assert not result.stderr
    return result.stdout


def _present_sample() -> bytes | str:
    """Wait for a usable actual host reply from now on, under the stated deadline.

    Returns
    -------
    bytes or str
        The first usable actual reply, or the diagnosis at the deadline.
    """
    poll = int(_property("PollIntervalUSec").decode("ascii").split()[1])
    return await_usable_reply(
        functools.partial(_property, "NTPMessage"),
        deadline_seconds=deadline_seconds(os.environ),
        interval_seconds=5.0,
        poll_interval_us=poll,
    )


@functools.cache
def host_sample() -> bytes | str:
    """Wait once per process for a usable actual host reply, under the stated deadline.

    Returns
    -------
    bytes or str
        The first usable actual reply, or the diagnosis at the deadline.
    """
    return _present_sample()


def launch_sample() -> bytes:
    """Return a usable reply of the host as it is now, for one launch on its clock.

    The host takes a new reply at every poll interval, so one that was usable when the session
    began can be followed by one that timesyncd ignored. Each launch therefore reads anew.

    Returns
    -------
    bytes
        The usable reply.
    """
    outcome = _present_sample()
    assert isinstance(outcome, bytes), outcome
    return outcome


@functools.cache
def _uses_host_sample(path: Path) -> bool:
    """Return whether one collected test module uses the host sample.

    Parameters
    ----------
    path : Path
        The module's file.

    Returns
    -------
    bool
        True when the module is, or imports, the clock subject sources or the self-bound
        launch inputs, or reads the sample.
    """
    text = path.read_text(encoding="utf-8")
    return any(marker in text for marker in _SAMPLE_USERS)


def gate_session(paths: Iterable[Path]) -> None:
    """End the session once with status 3 when collected tests need an unusable host sample.

    Parameters
    ----------
    paths : Iterable of Path
        The files of the collected test modules.

    Raises
    ------
    pytest.exit.Exception
        A collected module uses the host sample, and no usable reply arrived by the deadline.
    """
    if not any(_uses_host_sample(path) for path in set(paths)):
        return
    outcome = host_sample()
    if isinstance(outcome, str):
        raise pytest.exit.Exception(outcome, returncode=3)
