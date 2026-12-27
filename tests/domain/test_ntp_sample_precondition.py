# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — tests of the host NTP sample precondition

"""Pin the recorded NTP replies, and check the precondition against them, the host and pytest.

The usable reply below is real: ``busctl --system get-property org.freedesktop.timesync1
/org/freedesktop/timesync1 org.freedesktop.timesync1.Manager NTPMessage`` on a Linux x86_64
host running systemd 255 (255.4-1ubuntu8.18), captured at 2026-11-25T01:26:32Z (``date -u``).
Each unusable variant replaces exactly one of its space-separated tokens: the ignored flag
(token 17) by ``true``, the leap indicator (token 1) by ``3``, the stratum (token 4) by
``16``, or the packet count (token 18) by ``0``. Every reply is pinned by its SHA-256.

A session that collects a module using the host sample waits once, in the collecting process,
and ends with status 3 and the diagnosis when no usable reply arrives; with xdist workers that
process is the controller, so the diagnosis reaches the operator instead of a worker crash.
"""

import hashlib
import os
import subprocess
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS, source_python
from tests.domain.ntp_sample_precondition import (
    DEFAULT_DEADLINE_SECONDS,
    await_usable_reply,
    deadline_seconds,
    gate_session,
    host_sample,
    launch_sample,
    ntp_reply_problem,
)

_REPOSITORY = Path(__file__).resolve().parents[2]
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
    ("reply", "problem"),
    (
        (_USABLE, None),
        (_REPLIES["ignored"][0], "timesyncd ignored the last exchange (leap "),
        (_REPLIES["leap-unsynchronised"][0], "the leap indicator reports an unsynchronised clock"),
        (_REPLIES["stratum-16"][0], "the stratum is outside 1 to 15"),
        (_REPLIES["no-packets"][0], "no packet has been received"),
        (b"(t) 2048000000\n", "the reply is not a timesyncd NTPMessage"),
        (_USABLE.replace(b"false", b"f\xe4lse"), "the reply is not ASCII"),
        (_variant(6, "07064"), "field 6 is not a canonical integer"),
        (_variant(6, "x"), "field 6 is not a canonical integer"),
        (_variant(4, "4294967296"), "field 4 exceeds its 32-bit width"),
        (_variant(13, "2085978496000000"), "a timestamp is outside the unambiguous era"),
    ),
    ids=(
        "usable",
        "ignored",
        "leap-unsynchronised",
        "stratum-16",
        "no-packets",
        "another-shape",
        "not-ascii",
        "leading-zero",
        "not-an-integer",
        "beyond-the-width",
        "beyond-the-era",
    ),
)
def test_the_precondition_names_why_a_reply_is_unusable(reply: bytes, problem: str | None) -> None:
    """Each reply is usable, or named by its first failing condition without raising.

    Parameters
    ----------
    reply : bytes
        The reply.
    problem : str or None
        Expected start of the condition, None for the usable reply.
    """
    found = ntp_reply_problem(reply)
    if problem is None:
        assert found is None
    else:
        assert found is not None and found.startswith(problem)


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


@pytest.mark.parametrize(
    ("reply", "expected"),
    (
        (
            _variant(17, "true"),
            "timesyncd ignored the last exchange (leap 0, stratum 2, ignored true",
        ),
        (
            b"(t) 2048000000\n",
            "the reply is not a timesyncd NTPMessage; the sample is of unknown age",
        ),
    ),
    ids=("ignored", "another-shape"),
)
def test_the_waiter_diagnoses_a_reply_still_unusable_at_the_deadline(
    reply: bytes, expected: str
) -> None:
    """At the deadline the waiter returns the diagnosis, for any reply shape.

    Parameters
    ----------
    reply : bytes
        The reply that never becomes usable.
    expected : str
        Expected part of the diagnosis.
    """
    diagnosis = await_usable_reply(
        lambda: reply,
        deadline_seconds=0.0,
        interval_seconds=0.0,
        poll_interval_us=_POLL_INTERVAL_US,
    )
    assert isinstance(diagnosis, str) and expected in diagnosis
    assert "the 2048 s poll interval exceeds the deadline" in diagnosis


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
    sample = host_sample()
    assert isinstance(sample, bytes) and ntp_reply_problem(sample) is None


def test_every_launch_reads_the_host_sample_anew() -> None:
    """Two launches read the host twice, and each gets a usable reply."""
    first, second = launch_sample(), launch_sample()
    assert first is not second
    assert ntp_reply_problem(first) is None and ntp_reply_problem(second) is None


def test_a_session_without_sample_users_is_not_gated() -> None:
    """Collecting only modules that never use the host sample reads nothing and passes."""
    gate_session([_REPOSITORY / "tests/domain/test_module_entry_point_sources.py"])


def test_a_session_with_sample_users_passes_on_a_usable_host() -> None:
    """Collecting the clock subject module waits for, and here finds, a usable host sample."""
    gate_session([_REPOSITORY / "tests/domain/test_clock_subject_sources.py"])


def _ignored_busctl(directory: Path) -> Path:
    """Create a ``busctl`` stand-in that answers with the recorded ignored reply.

    Parameters
    ----------
    directory : Path
        Directory for the stand-in.

    Returns
    -------
    Path
        The directory to put first on ``PATH``.
    """
    directory.mkdir()
    script = directory / "busctl"
    ignored = _REPLIES["ignored"][0].decode("ascii").removesuffix("\n")
    script.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        f"  *PollIntervalUSec*) echo 't {_POLL_INTERVAL_US}' ;;\n"
        f"  *NTPMessage*) echo '{ignored}' ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return directory


@pytest.mark.parametrize(
    ("workers", "selected"),
    (
        ("2", "test_ntp_sample_precondition.py::test_the_actual_host_sample_is_usable"),
        ("0", "test_ntp_sample_precondition.py::test_the_actual_host_sample_is_usable"),
        ("0", "test_self_bound_launch.py::test_a_declaration_that_is_not_json_is_refused"),
    ),
)
def test_an_unusable_host_sample_ends_the_session_once_with_the_diagnosis(
    tmp_path: Path, workers: str, selected: str
) -> None:
    """With or without xdist workers, the session ends with status 3 and one diagnosis.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the stand-in and the inner session.
    workers : str
        The inner session's xdist worker count, as ``make test`` passes it.
    selected : str
        The one test of the inner session: one that reads the sample itself, or one of a module
        that launches the product on the host's clock.
    """
    standin = _ignored_busctl(tmp_path / "standin")
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH", "PYTEST_ADDOPTS", "PYTEST_XDIST_WORKER"):
        environment.pop(key, None)
    environment.update(
        PATH=str(standin) + os.pathsep + environment["PATH"],
        EMT_NTP_SAMPLE_DEADLINE_SECONDS="0",
        PYTHONDONTWRITEBYTECODE="1",
    )
    result = subprocess.run(
        source_python(
            "-B",
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-q",
            "-n",
            workers,
            "--dist=worksteal",
            f"--basetemp={tmp_path / 'inner'}",
            "tests/domain/" + selected,
        ),
        cwd=_REPOSITORY,
        env=environment,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    output = (result.stdout + result.stderr).decode("utf-8", errors="replace")
    assert result.returncode == 3, output
    assert "INTERNALERROR" not in output
    assert output.count("No usable host NTP sample within 0 s: timesyncd ignored") == 1
