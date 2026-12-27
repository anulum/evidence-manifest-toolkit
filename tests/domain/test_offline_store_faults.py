# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the command line's offline object store

"""Refuse an unsafe or failing offline object store of the command line as a storage error.

The real ``verify`` process reads every object through the directory named by
``--objects``. Each case makes that directory or one of its entries unsafe, or makes one
read or close of it fail under the pinned strace. Each run exits with status 3 and exactly
one storage reason, and writes no report. An object that grows while it is read is refused
at the caller's bound, and the store itself refuses a call that its contract excludes.
"""

import json
import os
import shutil
import signal
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS, await_stop, source_python, stop, traced_calls
from tests.conftest import actual_strace as actual_strace
from tests.domain.test_cli_evidence_sources import _inputs, _source

from evidence_manifest_toolkit import ConfigurationError, StorageError
from evidence_manifest_toolkit.offline import OfflineStore

_SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"
_REFUSAL = json.dumps(
    {
        "operation": "verify",
        "reasons": [
            {
                "claim_id": None,
                "code": "storage_error",
                "detail": "The requested local storage operation failed.",
                "pointer": None,
                "subject_digest": None,
            }
        ],
    },
    sort_keys=True,
    separators=(",", ":"),
).encode("ascii")


def _command(directory: Path) -> tuple[list[str], Path]:
    """Materialise the original verify command and return its arguments and object store.

    Parameters
    ----------
    directory : Path
        Owned command directory.

    Returns
    -------
    tuple
        The arguments, with a report path, and the object store directory.
    """
    arguments = _inputs(_source("verify-current-whole-fixture"), directory)
    objects = Path(arguments[arguments.index("--objects") + 1])
    return [*arguments, "--report", str(directory / "report.json")], objects


def _run(command: list[str], directory: Path) -> subprocess.CompletedProcess[bytes]:
    """Run one command from the source tree with the repository's child environment.

    Parameters
    ----------
    command : list of str
        The complete command.
    directory : Path
        Owned temporary directory.

    Returns
    -------
    subprocess.CompletedProcess
        The completed process.
    """
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(
        PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(directory), TMP=str(directory), TEMP=str(directory)
    )
    return subprocess.run(
        command,
        cwd=_SOURCE_ROOT,
        env=environment,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )


def _store_is_a_file(directory: Path, objects: Path) -> None:
    """Replace the object store with a regular file.

    Parameters
    ----------
    directory : Path
        Owned command directory.
    objects : Path
        The object store.
    """
    shutil.rmtree(objects)
    objects.write_bytes(b"not a directory")


def _store_is_a_symlink(directory: Path, objects: Path) -> None:
    """Replace the object store with a symbolic link to the real directory.

    Parameters
    ----------
    directory : Path
        Owned command directory.
    objects : Path
        The object store.
    """
    real = directory / "real-objects"
    objects.rename(real)
    objects.symlink_to(real, target_is_directory=True)


def _entry_is_a_symlink(directory: Path, objects: Path) -> None:
    """Replace the first stored object with a symbolic link to its moved bytes.

    Parameters
    ----------
    directory : Path
        Owned command directory.
    objects : Path
        The object store.
    """
    first = sorted(objects.iterdir())[0]
    moved = directory / "moved-object"
    first.rename(moved)
    first.symlink_to(moved)


def _entry_is_a_fifo(directory: Path, objects: Path) -> None:
    """Replace the first stored object with a named pipe.

    Parameters
    ----------
    directory : Path
        Owned command directory.
    objects : Path
        The object store.
    """
    first = sorted(objects.iterdir())[0]
    first.unlink()
    os.mkfifo(first)


@pytest.mark.parametrize(
    "change",
    (_store_is_a_file, _store_is_a_symlink, _entry_is_a_symlink, _entry_is_a_fifo),
    ids=("store-is-a-file", "store-is-a-symlink", "entry-is-a-symlink", "entry-is-a-fifo"),
)
def test_an_unsafe_object_store_is_a_storage_refusal(
    tmp_path: Path, change: Callable[[Path, Path], None]
) -> None:
    """A store that is no real directory, or an entry that is no regular file, is refused.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    change : callable
        The unsafe change.
    """
    command, objects = _command(tmp_path)
    change(tmp_path, objects)
    result = _run(source_python("-B", "-m", "evidence_manifest_toolkit", *command), tmp_path)
    assert (result.returncode, result.stdout, result.stderr) == (3, _REFUSAL, b"")
    assert not (tmp_path / "report.json").exists()


@pytest.mark.parametrize(
    ("target", "syscall"),
    (("entry", "read"), ("entry", "close"), ("store", "close")),
    ids=("object-read-fails", "object-close-fails", "store-close-fails"),
)
def test_a_failing_object_store_call_is_a_storage_refusal(
    tmp_path: Path, actual_strace: Path, target: str, syscall: str
) -> None:
    """A read or close of the store that the kernel fails with EIO is refused.

    The pinned strace confines the injection to calls on the named path with ``-P``.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    target : str
        Whether the first stored object or the store directory is named.
    syscall : str
        The failing call.
    """
    command, objects = _command(tmp_path)
    path = sorted(objects.iterdir())[0] if target == "entry" else objects
    trace = tmp_path / "native.trace"
    injection = "inject=" + syscall + ":error=EIO" + (":when=1" if target == "entry" else "")
    traced = [str(actual_strace), "-f", "-qq", "-o", str(trace), "-P", str(path)]
    traced += ["-e", "trace=" + syscall, "-e", injection]
    traced += source_python("-B", "-m", "evidence_manifest_toolkit", *command)
    result = _run(traced, tmp_path)
    assert (result.returncode, result.stdout, result.stderr) == (3, _REFUSAL, b"")
    assert any(b"EIO" in line and b"INJECTED" in line for line in traced_calls(trace))
    assert not (tmp_path / "report.json").exists()


def test_an_object_that_grows_while_it_is_read_is_refused(
    tmp_path: Path, actual_strace: Path
) -> None:
    """An object that passes its size check and then grows is refused at the blob bound.

    The pinned strace stops the process behind the call that measured the object. The test
    appends to the object and lets the process go on to its first read.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    """
    command, objects = _command(tmp_path)
    limits = json.loads(Path(command[command.index("--limits") + 1]).read_bytes())
    path = sorted(objects.iterdir())[0]
    trace = tmp_path / "native.trace"
    traced = [str(actual_strace), "-f", "--kill-on-exit", "-o", str(trace), "-P", str(path)]
    traced += ["-e", "trace=fstat,newfstatat,read"]
    traced += ["-e", "inject=fstat,newfstatat:signal=SIGSTOP:when=1"]
    traced += source_python("-B", "-m", "evidence_manifest_toolkit", *command)
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(
        PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(tmp_path), TMP=str(tmp_path), TEMP=str(tmp_path)
    )
    with subprocess.Popen(
        traced,
        cwd=_SOURCE_ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        tracee: int | None = None
        try:
            tracee = await_stop(process, trace, "The object was never measured.")
            (measured,) = traced_calls(trace)[:1]
            assert b"st_size=" in measured
            with path.open("ab") as stream:
                stream.write(b" " * limits["max_blob_bytes"])
            os.kill(tracee, signal.SIGCONT)
            output, errors = process.communicate(timeout=CHILD_SECONDS)
        finally:
            stop(process, resume=tracee)
    assert (process.returncode, errors) == (2, b"")
    (reason,) = json.loads(output)["reasons"]
    assert (reason["code"], reason["subject_digest"]) == ("limit_exceeded", "sha256:" + path.name)
    assert not (tmp_path / "report.json").exists()


@pytest.mark.parametrize(
    ("digest", "maximum", "pointer"),
    (("sha256:short", 1, "/resolver/digest"), ("sha256:" + "a" * 64, 0, "/resolver/max_bytes")),
    ids=("digest", "bound"),
)
def test_a_lookup_outside_the_contract_is_a_configuration_error(
    tmp_path: Path, digest: str, maximum: int, pointer: str
) -> None:
    """A malformed digest or a bound of zero is refused before the store is read.

    Parameters
    ----------
    tmp_path : Path
        Owned empty store.
    digest : str
        The requested digest.
    maximum : int
        The requested bound.
    pointer : str
        Expected position.
    """
    with OfflineStore(tmp_path) as store, pytest.raises(ConfigurationError) as caught:
        store.resolve_digest(digest, max_bytes=maximum)
    assert caught.value.reason.pointer == pointer


def test_a_closed_store_reads_nothing(tmp_path: Path) -> None:
    """Closing twice changes nothing, and a closed store refuses every lookup.

    Parameters
    ----------
    tmp_path : Path
        Owned store with one object.
    """
    (tmp_path / ("a" * 64)).write_bytes(b"{}")
    store = OfflineStore(tmp_path)
    assert store.resolve_digest("sha256:" + "a" * 64, max_bytes=2) == b"{}"
    store.close()
    store.close()
    with pytest.raises(StorageError) as caught:
        store.resolve_digest("sha256:" + "a" * 64, max_bytes=2)
    assert caught.value.reason.code == "storage_error"
