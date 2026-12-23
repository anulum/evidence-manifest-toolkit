# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — interruption of real process calls

"""Interrupt real process calls at every loop point and from a worker thread."""

import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from local_scaffold.processes import run_process
from tests.conftest import SOURCE, source_python

CHILD = (
    "import os,sys,time;"
    "open(sys.argv[1] + '.partial', 'w').write(str(os.getpid()));"
    "os.rename(sys.argv[1] + '.partial', sys.argv[1]);"
    "time.sleep(5)"
)
"""Publish the child's PID completely or not at all, then sleep five seconds."""
INTERRUPTED_PROGRAM = (
    "import signal,sys\n"
    "from pathlib import Path\n"
    "sys.path.insert(0, " + repr(str(SOURCE / "tools")) + ")\n"
    "from local_scaffold.cli import interrupted\n"
    "from local_scaffold.processes import run_process\n"
    "signal.signal(signal.SIGTERM, interrupted)\n"
    "try:\n"
    "    result = run_process([sys.executable, '-I', '-c', " + repr(CHILD) + ", sys.argv[2]],"
    " Path(sys.argv[1]), 120)\n"
    "except KeyboardInterrupt:\n"
    "    print('interrupted', signal.getsignal(signal.SIGTERM) is interrupted,"
    " signal.getsignal(signal.SIGINT) is signal.default_int_handler)\n"
    "else:\n"
    "    print('completed', result.exit_code)\n"
)
"""Install the CLI's handler, run CHILD through run_process, and report how the call ended."""


@pytest.mark.parametrize(
    ("syscall", "when", "signum"),
    [
        *(("epoll_ctl", str(number), "SIGTERM") for number in range(1, 9)),
        ("pidfd_open", "1", "SIGTERM"),
        ("pipe2", "1", "SIGTERM"),
        ("pipe2", "2", "SIGTERM"),
        ("pipe2", "3", "SIGTERM"),
        ("kill", "1", "SIGTERM"),
        ("epoll_ctl", "2+", "SIGTERM"),
        ("epoll_ctl", "3", "SIGINT"),
        ("epoll_ctl", "5", "SIGINT"),
    ],
)
def test_actual_interruption_at_any_loop_point_ends_cleanly(
    actual_strace: Path, tmp_path: Path, syscall: str, when: str, signum: str
) -> None:
    """A real signal anywhere in the loop's startup, run or teardown ends the call cleanly.

    Parameters
    ----------
    actual_strace : Path
        Pinned strace, tracing only the calling program and injecting the signal at one call.
    tmp_path : Path
        Owned child directory, also holding the child's published PID and the trace.
    syscall : str
        Injected system call: the loop's self-pipe, the child's pipes, pidfd and exit
        registrations, their removal, or the group cleanup.
    when : str
        Which call of that system call receives the signal; ``2+`` repeats it on every later call.
    signum : str
        SIGTERM through the CLI's handler, or SIGINT through Python's.
    """
    child = tmp_path / "child.pid"
    trace = tmp_path / "interruption.native-trace"
    result = subprocess.run(
        [
            str(actual_strace),
            "-qq",
            "-o",
            str(trace),
            "-e",
            "trace=epoll_ctl,pidfd_open,pipe2,kill",
            "-e",
            "inject=" + syscall + ":signal=" + signum + ":when=" + when,
            *source_python("-c", INTERRUPTED_PROGRAM, str(tmp_path), str(child)),
        ],
        capture_output=True,
        timeout=90,  # Below the 120 seconds of the call, so one that waits for its deadline fails.
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, b"interrupted True True\n", b"")
    assert "--- " + signum + " " in trace.read_text()
    if child.exists():
        assert not Path("/proc", child.read_text()).exists()


def test_worker_thread_call_keeps_the_plain_path(tmp_path: Path) -> None:
    """A call from a worker thread runs and leaves the main thread's handlers untouched.

    Parameters
    ----------
    tmp_path : Path
        Owned child directory.
    """
    before = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
    with ThreadPoolExecutor(1) as pool:
        result = pool.submit(
            run_process, [sys.executable, "-I", "-c", "print('worker-output')"], tmp_path
        ).result()
    assert (result.exit_code, result.stdout, result.stderr) == (0, b"worker-output\n", b"")
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == before
