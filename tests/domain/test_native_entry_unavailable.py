# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — native entry observations the kernel or interpreter cannot supply

"""Report a native entry observation as unavailable when its host cannot supply one.

Each case runs the real observation in its own process on a host that lacks one thing it
needs: the ``i686`` personality reports another machine, an interpreter whose build
configuration names no ``SOABI``, a process identifier other than the one ``/proc`` shows,
a boot identifier longer than its bound, or a kernel that refuses the clock query. The
observation names its cause and invents no sample. The same process without the fault
observes a sample.
"""

import ctypes
import os
import signal
import struct
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS, source_python
from tests.conftest import actual_strace as actual_strace

from evidence_manifest_toolkit._entry_observation import process_start_identity

_SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"
_BOOT = "/proc/sys/kernel/random/boot_id"
_PROGRAM = """from evidence_manifest_toolkit._entry_observation import (
    NativeEntryUnavailable,
    capture_verifier_entry,
)

entry = capture_verifier_entry()
if isinstance(entry, NativeEntryUnavailable):
    print(entry.cause, entry.system_errno)
else:
    print("observed", entry.process_id > 1 and entry.resolution_ns > 0)
"""


def _environment(directory: Path) -> dict[str, str]:
    """Return the environment of an observing process.

    Parameters
    ----------
    directory : Path
        Owned temporary directory.

    Returns
    -------
    dict
        This process's environment without its import path.
    """
    environment = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(directory)}
    environment.pop("PYTHONPATH", None)
    return environment


def _observe(directory: Path, prefix: list[str], **changed: str) -> str:
    """Run the observation in its own process and return the line it prints.

    Parameters
    ----------
    directory : Path
        Owned temporary directory.
    prefix : list of str
        The command that starts the interpreter on the changed host, or nothing.
    **changed : str
        Changed environment variables.

    Returns
    -------
    str
        The cause and system error number, or ``observed True``.
    """
    result = subprocess.run(
        [*prefix, *source_python("-B", "-c", _PROGRAM)],
        cwd=_SOURCE_ROOT,
        env={**_environment(directory), **changed},
        capture_output=True,
        text=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stderr) == (0, "")
    return result.stdout.rstrip("\n")


def test_the_unchanged_host_supplies_an_observation(tmp_path: Path) -> None:
    """Without a fault the same process observes its own identity and clock resolution.

    Parameters
    ----------
    tmp_path : Path
        Owned temporary directory.
    """
    assert _observe(tmp_path, []) == "observed True"


def test_another_machine_personality_is_an_unsupported_abi(tmp_path: Path) -> None:
    """Under the ``i686`` personality the kernel reports a machine the method does not support.

    Parameters
    ----------
    tmp_path : Path
        Owned temporary directory.
    """
    assert _observe(tmp_path, ["setarch", "i686"]) == "unsupported_abi None"


def test_an_interpreter_without_an_soabi_is_an_unsupported_abi(tmp_path: Path) -> None:
    """An interpreter whose build configuration names no extension ABI is not supported.

    The interpreter reads its build configuration from the module that
    ``_PYTHON_SYSCONFIGDATA_NAME`` names; this one holds the original values without ``SOABI``.

    Parameters
    ----------
    tmp_path : Path
        Owned directory with the configuration module.
    """
    original = next(name for name in sys.modules if name.startswith("_sysconfigdata_"))
    (tmp_path / "sysconfigdata_without_soabi.py").write_text(
        "from importlib import import_module\n\n"
        f"original = import_module({original!r}).build_time_vars\n"
        'build_time_vars = {name: original[name] for name in original if name != "SOABI"}\n',
        encoding="utf-8",
    )
    observed = _observe(
        tmp_path,
        [],
        PYTHONPATH=str(tmp_path),
        _PYTHON_SYSCONFIGDATA_NAME="sysconfigdata_without_soabi",
    )
    assert observed == "unsupported_abi None"


@pytest.mark.parametrize(
    ("options", "expected"),
    (
        (["-e", "trace=getpid", "-e", "inject=getpid:retval=1"], "identity_read_failed None"),
        (
            ["-P", _BOOT, "-e", "trace=read", "-e", "inject=read:retval=4096:when=1"],
            "identity_read_failed None",
        ),
        (
            ["-P", _BOOT, "-e", "trace=openat", "-e", "inject=openat:error=EACCES"],
            "identity_read_failed 13",
        ),
        (
            [
                "-e",
                "trace=adjtimex,clock_adjtime",
                "-e",
                "inject=adjtimex,clock_adjtime:error=EPERM",
            ],
            "native_read_failed 1",
        ),
    ),
    ids=("other-process", "boot-identifier-too-long", "boot-identifier-denied", "clock-denied"),
)
def test_a_kernel_that_refuses_a_native_source_is_named(
    tmp_path: Path, actual_strace: Path, options: list[str], expected: str
) -> None:
    """A kernel answer the method cannot use is reported with its cause and error number.

    Parameters
    ----------
    tmp_path : Path
        Owned temporary directory.
    actual_strace : Path
        The pinned strace, which changes the one kernel answer.
    options : list of str
        Its injection.
    expected : str
        The printed cause and system error number.
    """
    trace = tmp_path / "native.trace"
    prefix = [str(actual_strace), "-f", "-qq", "-o", str(trace), *options]
    assert _observe(tmp_path, prefix) == expected
    assert b"(INJECTED)" in trace.read_bytes()


@pytest.mark.parametrize(
    ("change", "message"),
    (
        (lambda raw: raw.replace(b") ", b")", 1), "Incomplete native process source."),
        (lambda raw: raw.rsplit(b" ", 40)[0], "Incomplete native process source."),
        (lambda raw: b"0" + raw, "Invalid native process integer encoding."),
        (lambda raw: b"9" * 20 + raw[raw.index(b" (") :], "Invalid native process identity."),
    ),
    ids=("no-command-end", "too-few-fields", "leading-zero", "beyond-64-bits"),
)
def test_a_malformed_process_source_is_refused(
    change: Callable[[bytes], bytes], message: str
) -> None:
    """A process source without its fields, or with an integer Linux never writes, is refused.

    Parameters
    ----------
    change : callable
        The change to this process's own ``/proc`` source.
    message : str
        Expected refusal.
    """
    raw = Path("/proc/self/stat").read_bytes()
    assert process_start_identity(raw)[0] == os.getpid()
    with pytest.raises(ValueError, match=message):
        process_start_identity(change(raw))


def _refuse_clock_resolution() -> None:
    """Refuse this process the clock resolution system call, and stop it when it executes.

    A seccomp filter answers the call with ``EPERM`` and allows every other call.
    ``PTRACE_TRACEME`` then stops the process at its ``exec``, before its first instruction.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    program = b"".join(
        struct.pack("=HBBI", *instruction)
        for instruction in (
            (0x20, 0, 0, 0),  # Load the system call number.
            (0x15, 0, 1, 229),  # Skip one instruction unless it is x86-64 clock_getres.
            (0x06, 0, 0, 0x00050001),  # Answer EPERM.
            (0x06, 0, 0, 0x7FFF0000),  # Allow.
        )
    )
    instructions = ctypes.create_string_buffer(program, len(program))
    selected = ctypes.create_string_buffer(
        struct.pack("@HP", len(program) // 8, ctypes.addressof(instructions))
    )
    zero = ctypes.c_ulong(0)
    if (
        libc.prctl(38, ctypes.c_ulong(1), zero, zero, zero) != 0
        or libc.prctl(22, ctypes.c_ulong(2), selected, zero, zero) != 0
        or libc.ptrace(0, 0, None, None) != 0
    ):
        raise OSError(ctypes.get_errno(), "The clock filter was not installed.")


def _hide_the_vdso(process_id: int) -> None:
    """Remove the vDSO from a process stopped at its ``exec``, then let it run.

    The C library answers a clock resolution query from the vDSO without a system call.
    A kernel without one passes no ``AT_SYSINFO_EHDR`` entry in the auxiliary vector.

    Parameters
    ----------
    process_id : int
        The stopped child.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    registers = (ctypes.c_ulong * 27)()
    assert libc.ptrace(12, process_id, None, registers) == 0
    with open(f"/proc/{process_id}/mem", "r+b", buffering=0) as memory:

        def words(position: int, count: int) -> tuple[int, ...]:
            """Read consecutive native words of the child's initial stack."""
            memory.seek(position)
            return struct.unpack(f"@{count}Q", memory.read(8 * count))

        position = registers[19]
        position += 8 * (words(position, 1)[0] + 2)
        while words(position, 1) != (0,):
            position += 8
        position += 8
        while (entry := words(position, 1)[0]) != 33:
            assert entry != 0
            position += 16
        memory.seek(position)
        assert memory.write(struct.pack("@Q", 1)) == 8
    assert libc.ptrace(17, process_id, None, None) == 0


def test_a_kernel_that_refuses_the_clock_resolution_is_named(tmp_path: Path) -> None:
    """Without a vDSO and with the system call denied, the resolution query names its errno.

    Parameters
    ----------
    tmp_path : Path
        Owned temporary directory.
    """
    with subprocess.Popen(
        source_python("-B", "-c", _PROGRAM),
        cwd=_SOURCE_ROOT,
        env=_environment(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        preexec_fn=_refuse_clock_resolution,
    ) as child:
        _, status = os.waitpid(child.pid, 0)
        assert os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGTRAP
        _hide_the_vdso(child.pid)
        assert child.communicate(timeout=CHILD_SECONDS) == (b"native_read_failed 1\n", b"")
    assert child.returncode == 0
