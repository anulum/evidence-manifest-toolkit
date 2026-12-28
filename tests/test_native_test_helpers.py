# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance
"""Exercise the shared helpers that stop native test children and read their records."""

import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import CHILD_SECONDS, SOURCE, stop, traced_calls

INTERLEAVED = b"""\
1982373 execve("/bin/sh", ["/bin/sh"], 0x7fffab3c7d98 /* 48 vars */) = 0
1982375 execve("/usr/bin/true", ["/usr/bin/true"], 0x56749e762e88 /* 48 vars */ <unfinished ...>
1982374 execve("/usr/bin/git", ["/usr/bin/git"], 0x56749e762e88 /* 48 vars */ <unfinished ...>
1982375 <... execve resumed>)           = 0
1982375 +++ exited with 0 +++
1982374 <... execve resumed>)           = 0
1982373 wait4(-1,  <unfinished ...>
1982380 <... read resumed>"", 1)            = 0
"""
"""Lines in the form of strace 6.8, shortened: two children start together, the last call runs."""
PADDED = b"""\
9874  execve("/usr/bin/true", ["/usr/bin/true"], 0x58bf7479ed18 /* 47 vars */ <unfinished ...>
7     +++ exited with 0 +++
9874  <... execve resumed>) = 0
9874  +++ exited with 0 +++
12345 +++ exited with 0 +++
"""
"""Lines in the form of strace 6.8: a process number takes at least five characters."""


def test_traced_calls_join_what_another_process_interrupted(tmp_path: Path) -> None:
    """A call that strace split has its result on its own line; one that still runs has none."""
    trace = tmp_path / "interleaved.trace"
    assert traced_calls(trace) == []
    trace.write_bytes(INTERLEAVED)
    lines = traced_calls(trace)
    assert [line.split()[0] for line in lines] == [
        b"1982373",
        b"1982375",
        b"1982374",
        b"1982375",
        b"1982373",
        b"1982380",
    ]
    assert lines[1].endswith(b"/* 48 vars */)           = 0")
    assert b'"/usr/bin/git"' in lines[2] and lines[2].endswith(b"/* 48 vars */)           = 0")
    assert lines[3] == b"1982375 +++ exited with 0 +++"
    assert lines[4] == b"1982373 wait4(-1,  <unfinished ...>"
    assert lines[5] == b'1982380 <... read resumed>"", 1)            = 0'


def test_traced_calls_write_one_space_behind_a_short_process_number(tmp_path: Path) -> None:
    """Strace fills a number of fewer than five digits up; the lines read the same on every machine."""
    trace = tmp_path / "padded.trace"
    trace.write_bytes(PADDED)
    assert traced_calls(trace) == [
        b'9874 execve("/usr/bin/true", ["/usr/bin/true"], 0x58bf7479ed18 /* 47 vars */) = 0',
        b"7 +++ exited with 0 +++",
        b"9874 +++ exited with 0 +++",
        b"12345 +++ exited with 0 +++",
    ]


def test_stop_closes_the_pipes_of_the_child() -> None:
    """No pipe of the child stays open, neither read to its end nor abandoned."""
    child = subprocess.Popen(["/bin/sleep", "600"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stop(child)
    assert child.stdout is not None and child.stdout.closed
    assert child.stderr is not None and child.stderr.closed


CHILD_HANDLER = "import signal;print(signal.getsignal(signal.SIGINT) is signal.default_int_handler)"


def test_a_child_starts_with_the_default_interrupt_handler() -> None:
    """A child of a test can be interrupted, whatever the caller of the suite does with the signal."""
    child = subprocess.run(
        [sys.executable, "-I", "-c", CHILD_HANDLER],
        capture_output=True,
        check=True,
        timeout=CHILD_SECONDS,
    )
    assert child.stdout == b"True\n"


@pytest.mark.parametrize("option", ["--default-signal=INT", "--ignore-signal=INT"])
def test_the_suite_does_not_pass_on_an_ignored_interrupt(option: str, tmp_path: Path) -> None:
    """A shell starts a background command with SIGINT ignored; the interruption tests still run."""
    name = test_a_child_starts_with_the_default_interrupt_handler.__name__
    suite = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    nested = subprocess.run(
        ["env", option, *suite, f"--basetemp={tmp_path / 'nested'}", f"{Path(__file__)}::{name}"],
        cwd=SOURCE,
        capture_output=True,
        check=False,
        timeout=CHILD_SECONDS,
    )
    assert nested.returncode == 0, (nested.stdout, nested.stderr)
