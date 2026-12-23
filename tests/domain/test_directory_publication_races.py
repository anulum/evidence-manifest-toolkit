# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — directory publication while another process changes the parent

"""Publish a sealed directory while another process changes the entries it works with.

The real unsigned ``seal`` process runs under the pinned strace, which holds one kernel
call long enough for this test to change the entry that the process just made or checked.
The publication refuses, never removes the foreign entry and never publishes it.
"""

import os
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS, source_python
from tests.conftest import actual_strace as actual_strace
from tests.domain.test_cli_evidence_sources import _inputs, _source
from tests.domain.test_directory_publication_faults import _SOURCE_ROOT, _STORAGE, _transport

from evidence_manifest_toolkit import StorageError
from evidence_manifest_toolkit._directory_publication import publish_directory

_UNAVAILABLE = ("configuration_error", "Native publication is unavailable.")
_HOLD = "2000000"


def _entry(directory: Path, pattern: str) -> Path:
    """Wait for the one entry that the publication makes under a pattern.

    Parameters
    ----------
    directory : Path
        The publication's parent directory.
    pattern : str
        Name pattern of the entry.

    Returns
    -------
    Path
        The entry.
    """
    deadline = time.monotonic() + CHILD_SECONDS
    while time.monotonic() < deadline:
        found = list(directory.glob(pattern))
        if found:
            assert len(found) == 1
            return found[0]
        time.sleep(0.001)
    raise AssertionError("The publication never made " + pattern)


def _seal_while(
    strace: Path, directory: Path, injection: str, change: Callable[[Path], None]
) -> tuple[int, bytes, bytes]:
    """Run the unsigned seal command and change its parent directory while a call is held.

    Parameters
    ----------
    strace : Path
        The pinned strace.
    directory : Path
        Owned command directory, whose ``out`` is the requested output.
    injection : str
        The strace injection that holds one call.
    change : callable
        The change, which first waits for the entry it changes.

    Returns
    -------
    tuple
        Exit status, standard output and standard error.
    """
    arguments = _inputs(_source("seal-unsigned-whole-fixture"), directory)
    command = [str(strace), "-f", "-qq", "-o", str(directory / "native.trace")]
    command += ["-e", "trace=renameat2,fsync", "-e", injection]
    command += source_python(
        "-B", "-m", "evidence_manifest_toolkit", *arguments, "--output", str(directory / "out")
    )
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(
        PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(directory), TMP=str(directory), TEMP=str(directory)
    )
    with subprocess.Popen(
        command,
        cwd=_SOURCE_ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        change(directory)
        output, errors = process.communicate(timeout=CHILD_SECONDS)
    assert b"DELAYED" in (directory / "native.trace").read_bytes()
    return process.returncode, output, errors


def _foreign(directory: Path) -> Path:
    """Make another process's empty directory.

    Parameters
    ----------
    directory : Path
        The publication's parent directory.

    Returns
    -------
    Path
        The directory.
    """
    foreign = directory / "foreign"
    foreign.mkdir()
    return foreign


def test_a_replaced_probe_target_is_not_the_moved_directory(
    tmp_path: Path, actual_strace: Path
) -> None:
    """A directory that replaced the moved probe directory is noticed and left in place.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    """
    foreign = _foreign(tmp_path)
    identity = foreign.stat().st_ino

    def change(directory: Path) -> None:
        """Replace the moved probe directory before its rename returns."""
        foreign.rename(_entry(directory, ".emt-probe-*-target"))

    outcome = _seal_while(
        actual_strace, tmp_path, "inject=renameat2:delay_exit=" + _HOLD + ":when=1", change
    )
    assert outcome == (3, _transport(*_STORAGE), b"")
    (left,) = tmp_path.glob(".emt-*")
    assert left.name.endswith("-target") and left.stat().st_ino == identity
    assert not (tmp_path / "out").exists()


def test_a_vanished_probe_competitor_ends_the_probe_as_unsupported(
    tmp_path: Path, actual_strace: Path
) -> None:
    """The exclusion probe that suddenly succeeds proves nothing, so nothing is published.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    """

    def change(directory: Path) -> None:
        """Remove the occupied probe directory before the second rename starts."""
        _entry(directory, ".emt-probe-*-target")
        _entry(directory, ".emt-probe-*-occupied").rmdir()

    outcome = _seal_while(
        actual_strace, tmp_path, "inject=renameat2:delay_enter=" + _HOLD + ":when=2", change
    )
    assert outcome == (4, _transport(*_UNAVAILABLE), b"")
    assert not list(tmp_path.glob(".emt-*"))
    assert not (tmp_path / "out").exists()


def test_a_replaced_probe_competitor_is_not_the_original(
    tmp_path: Path, actual_strace: Path
) -> None:
    """A directory that replaced the occupied probe directory is noticed and left in place.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    """
    foreign = _foreign(tmp_path)
    identity = foreign.stat().st_ino

    def change(directory: Path) -> None:
        """Replace the occupied probe directory before the second rename starts."""
        _entry(directory, ".emt-probe-*-target")
        foreign.rename(_entry(directory, ".emt-probe-*-occupied"))

    outcome = _seal_while(
        actual_strace, tmp_path, "inject=renameat2:delay_enter=" + _HOLD + ":when=2", change
    )
    assert outcome == (3, _transport(*_STORAGE), b"")
    assert identity in {path.stat().st_ino for path in tmp_path.glob(".emt-probe-*")}
    assert not (tmp_path / "out").exists()


def test_a_replaced_staging_directory_is_never_published(
    tmp_path: Path, actual_strace: Path
) -> None:
    """A directory that replaced the complete staging directory is neither published nor removed.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    """
    foreign = _foreign(tmp_path)
    (foreign / "content.json").write_bytes(b"another process's file")
    identity = foreign.stat().st_ino
    aside = tmp_path / "aside"

    def change(directory: Path) -> None:
        """Replace the staging directory while its last synchronisation is held."""
        stage = _entry(_entry(directory, ".emt-seal-*"), "refs.json").parent
        stage.rename(aside)
        foreign.rename(stage)

    outcome = _seal_while(
        actual_strace, tmp_path, "inject=fsync:delay_enter=" + _HOLD + ":when=3", change
    )
    assert outcome == (3, _transport(*_STORAGE), b"")
    (left,) = tmp_path.glob(".emt-*")
    assert left.stat().st_ino == identity
    assert (left / "content.json").read_bytes() == b"another process's file"
    assert {path.name for path in aside.iterdir()} == {"content.json", "refs.json"}
    assert not (tmp_path / "out").exists()


def test_a_replaced_staged_file_is_never_removed(tmp_path: Path, actual_strace: Path) -> None:
    """A failed synchronisation removes the process's own files and leaves a foreign one.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    """
    foreign = tmp_path / "foreign"
    foreign.write_bytes(b"another process's file")

    def change(directory: Path) -> None:
        """Replace the staged references while the failing synchronisation is held."""
        foreign.rename(_entry(_entry(directory, ".emt-seal-*"), "refs.json"))

    outcome = _seal_while(
        actual_strace,
        tmp_path,
        "inject=fsync:error=EIO:delay_enter=" + _HOLD + ":when=3",
        change,
    )
    assert outcome == (3, _transport(*_STORAGE), b"")
    (stage,) = tmp_path.glob(".emt-*")
    (left,) = stage.iterdir()
    assert (left.name, left.read_bytes()) == ("refs.json", b"another process's file")
    assert not (tmp_path / "out").exists()


def test_an_unreadable_staging_directory_is_removed(tmp_path: Path) -> None:
    """A staging directory that its own mode makes unreadable is removed before anything is written.

    Parameters
    ----------
    tmp_path : Path
        Owned parent directory.
    """
    assert os.geteuid() != 0
    previous = os.umask(0o777)
    try:
        with pytest.raises(StorageError) as caught:
            publish_directory(tmp_path / "out", {"content.json": b"{}"})
    finally:
        os.umask(previous)
    assert caught.value.reason.code == "storage_error"
    assert not list(tmp_path.iterdir())


def test_a_missing_parent_directory_is_a_storage_refusal(tmp_path: Path) -> None:
    """A destination whose parent does not exist is refused and the parent is not made.

    Parameters
    ----------
    tmp_path : Path
        Owned directory.
    """
    with pytest.raises(StorageError) as caught:
        publish_directory(tmp_path / "absent" / "out", {"content.json": b"{}"})
    assert caught.value.reason.code == "storage_error"
    assert not list(tmp_path.iterdir())


_WITHOUT_RENAMEAT2 = """
import ctypes
import sys
from pathlib import Path

from evidence_manifest_toolkit import ConfigurationError
from evidence_manifest_toolkit._directory_publication import publish_directory

assert not hasattr(ctypes.CDLL(None), "renameat2")
try:
    publish_directory(Path(sys.argv[1]), {"content.json": b"{}"})
except ConfigurationError as error:
    print(error.reason.detail)
"""


def test_a_c_library_without_renameat2_is_unsupported(tmp_path: Path) -> None:
    """A host whose C library exports no ``renameat2`` is refused and nothing stays behind.

    The child process loads a copy of the host's C library in which the exported name reads
    ``renameatX``, so the real symbol lookup fails.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the library copy and the requested output.
    """
    mapped = {
        line.split()[-1]
        for line in Path("/proc/self/maps").read_text(encoding="utf-8").splitlines()
        if line.endswith("/libc.so.6")
    }
    (library,) = mapped
    data = Path(library).read_bytes()
    assert data.count(b"\0renameat2\0") == 1
    libraries = tmp_path / "libraries"
    libraries.mkdir()
    copy = libraries / "libc.so.6"
    copy.write_bytes(data.replace(b"\0renameat2\0", b"\0renameatX\0"))
    shutil.copymode(library, copy)
    parent = tmp_path / "parent"
    parent.mkdir()
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(
        LD_LIBRARY_PATH=str(libraries), PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(tmp_path)
    )
    result = subprocess.run(
        source_python("-B", "-c", _WITHOUT_RENAMEAT2, str(parent / "out")),
        cwd=_SOURCE_ROOT,
        env=environment,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stderr) == (0, b"")
    assert result.stdout == b"Native publication is unavailable.\n"
    assert not list(parent.iterdir())
