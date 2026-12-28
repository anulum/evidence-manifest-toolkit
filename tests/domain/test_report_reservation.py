# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — a self-bound report name is held until its report replaces it

"""Check that the self-bound command holds its report name from the first capture to the report.

Two tests run a real process under the pinned strace. In one, strace answers ``renameat2`` as a
kernel without the exchange does. In the other it stops the command before its first link into
the object store, and this test acts as the other writer meanwhile.
"""

import hashlib
import json
import os
import signal
import stat
import subprocess
from fractions import Fraction
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS, await_stop, source_python, stop, traced_calls
from tests.conftest import actual_strace as actual_strace
from tests.domain.self_bound_inputs import SelfBoundInputs, self_bound_inputs

from evidence_manifest_toolkit import ConfigurationError, InputRefused, StorageError
from evidence_manifest_toolkit._cli_operations import self_bound_command
from evidence_manifest_toolkit._clock_verdict import CHECK_IDS
from evidence_manifest_toolkit._report_reservation import (
    publish_reserved_report,
    release_report,
    reserve_report,
)

QUALIFIED = Fraction(15, 1_000_000)
_SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"

_PUBLISH = """
import sys
from pathlib import Path

from evidence_manifest_toolkit import ConfigurationError, StorageError
from evidence_manifest_toolkit._report_reservation import publish_reserved_report, reserve_report

step = "reserve"
try:
    reservation = reserve_report(Path(sys.argv[1]))
    step = "publish"
    if len(sys.argv) > 2:
        Path(sys.argv[1]).unlink()
        Path(sys.argv[1]).write_bytes(sys.argv[2].encode())
    publish_reserved_report(reservation, b"the report")
except (ConfigurationError, StorageError) as error:
    print(step, error.reason.detail)
"""


def _environment(directory: Path) -> dict[str, str]:
    """Return a child's environment without source overlays, with its temporary files in place.

    Parameters
    ----------
    directory : Path
        Owned temporary directory.

    Returns
    -------
    dict of str to str
        The environment.
    """
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(
        PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(directory), TMP=str(directory), TEMP=str(directory)
    )
    return environment


def _names(directory: Path) -> list[str]:
    """Return the immediate names of ``directory``, sorted."""
    return sorted(path.name for path in directory.iterdir())


def test_a_reservation_is_an_empty_private_file_that_refuses_a_second_writer(
    tmp_path: Path,
) -> None:
    """The name is created empty, readable by its owner only, and cannot be created again."""
    report = tmp_path / "report.json"
    reservation = reserve_report(report)
    try:
        assert report.read_bytes() == b""
        assert stat.S_IMODE(report.stat().st_mode) == 0o600
        with pytest.raises(FileExistsError):
            os.open(report, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with pytest.raises(ConfigurationError) as caught:
            reserve_report(report)
        assert caught.value.reason.pointer == "/report"
    finally:
        release_report(reservation)
    assert _names(tmp_path) == []


def test_a_taken_name_or_link_is_refused_and_left_alone(tmp_path: Path) -> None:
    """A file or a dangling link under the name refuses at /report and stays as it was."""
    taken = tmp_path / "taken.json"
    taken.write_bytes(b"earlier")
    link = tmp_path / "link.json"
    link.symlink_to(tmp_path / "absent")
    for path in (taken, link):
        with pytest.raises(ConfigurationError) as caught:
            reserve_report(path)
        assert caught.value.reason.pointer == "/report"
    assert taken.read_bytes() == b"earlier"
    assert link.is_symlink() and not link.exists()


def test_a_reservation_in_a_missing_directory_is_a_storage_refusal(tmp_path: Path) -> None:
    """The parent must exist; nothing is created when it does not."""
    with pytest.raises(StorageError):
        reserve_report(tmp_path / "absent" / "report.json")
    assert _names(tmp_path) == []


@pytest.mark.parametrize("name", ["absent\0/report.json", "report\0.json"])
def test_a_name_with_a_nul_character_is_a_storage_refusal(tmp_path: Path, name: str) -> None:
    """No file appears, neither under the given name nor under its part before the character."""
    with pytest.raises(StorageError):
        reserve_report(tmp_path / name)
    assert _names(tmp_path) == []


def test_the_report_replaces_its_reservation_and_leaves_nothing_else(tmp_path: Path) -> None:
    """The whole report takes the name in one exchange; no staged or reserved file remains."""
    report = tmp_path / "report.json"
    reservation = reserve_report(report)
    publish_reserved_report(reservation, b'{"report": true}\n')
    assert report.read_bytes() == b'{"report": true}\n'
    assert stat.S_IMODE(report.stat().st_mode) == 0o600
    assert _names(tmp_path) == ["report.json"]


def test_a_reservation_another_writer_replaced_is_not_overwritten(tmp_path: Path) -> None:
    """A file put under the name in place of the reservation is restored and refuses."""
    report = tmp_path / "report.json"
    reservation = reserve_report(report)
    report.unlink()
    report.write_bytes(b"another writer")
    with pytest.raises(StorageError):
        publish_reserved_report(reservation, b"the report")
    assert report.read_bytes() == b"another writer"
    assert _names(tmp_path) == ["report.json"]


def test_releasing_leaves_another_writer_s_file_in_place(tmp_path: Path) -> None:
    """Only this process's own reservation is removed when it is released."""
    report = tmp_path / "report.json"
    reservation = reserve_report(report)
    report.unlink()
    report.write_bytes(b"another writer")
    release_report(reservation)
    assert report.read_bytes() == b"another writer"


def test_releasing_a_reservation_that_is_already_gone_is_harmless(tmp_path: Path) -> None:
    """A name another writer removed is simply no longer there to release."""
    report = tmp_path / "report.json"
    reservation = reserve_report(report)
    report.unlink()
    release_report(reservation)
    assert _names(tmp_path) == []


def test_a_directory_that_cannot_be_written_refuses_the_reservation(tmp_path: Path) -> None:
    """The name cannot be created, so storage refuses and nothing is left behind."""
    tmp_path.chmod(0o555)
    try:
        with pytest.raises(StorageError):
            reserve_report(tmp_path / "report.json")
    finally:
        tmp_path.chmod(0o755)
    assert _names(tmp_path) == []


def test_a_report_that_cannot_be_staged_refuses_and_keeps_no_stage(tmp_path: Path) -> None:
    """Once the directory turns read-only no stage can be created; the refusal stages nothing.

    The reservation cannot be removed from a read-only directory either, so it stays empty
    under the report's name, as the release documents.
    """
    report = tmp_path / "report.json"
    reservation = reserve_report(report)
    tmp_path.chmod(0o555)
    try:
        with pytest.raises(StorageError):
            publish_reserved_report(reservation, b"the report")
    finally:
        tmp_path.chmod(0o755)
    assert _names(tmp_path) == ["report.json"]
    assert report.read_bytes() == b""


def test_a_reservation_another_writer_removed_refuses_and_keeps_no_stage(tmp_path: Path) -> None:
    """With the reservation gone, the kernel refuses the exchange; the stage is removed too."""
    report = tmp_path / "report.json"
    reservation = reserve_report(report)
    report.unlink()
    with pytest.raises(StorageError):
        publish_reserved_report(reservation, b"the report")
    assert _names(tmp_path) == []


@pytest.mark.parametrize(
    ("refusal", "call", "step"),
    [
        ("ENOSYS", 1, "reserve"),
        ("EINVAL", 1, "reserve"),
        ("EOPNOTSUPP", 1, "reserve"),
        ("EINVAL", 2, "publish"),
    ],
)
def test_a_kernel_without_the_exchange_is_an_unsupported_host(
    tmp_path: Path, actual_strace: Path, refusal: str, call: int, step: str
) -> None:
    """A real process whose ``renameat2`` ends with ``refusal`` refuses and leaves nothing.

    The reservation already makes the exchange that the report needs, so a host without it
    refuses there. The last case is a host that loses it in between.

    Parameters
    ----------
    tmp_path : Path
        Owned directory.
    actual_strace : Path
        The pinned strace.
    refusal : str
        The kernel's answer.
    call : int
        The number of the ``renameat2`` call that is refused.
    step : str
        The operation that makes this call.
    """
    published = tmp_path / "published"
    published.mkdir()
    trace = tmp_path / "native.trace"
    command = [str(actual_strace), "-f", "-qq", "-o", str(trace), "-e", "signal=none"]
    command += ["-e", "trace=renameat2"]
    command += ["-e", f"inject=renameat2:error={refusal}:when={call}"]
    command += source_python("-B", "-c", _PUBLISH, str(published / "report.json"))
    result = subprocess.run(
        command,
        cwd=_SOURCE_ROOT,
        env=_environment(tmp_path),
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (
        0,
        f"{step} Native publication is unavailable.\n".encode(),
        b"",
    )
    calls = traced_calls(trace)
    assert len(calls) == call and all(b"RENAME_EXCHANGE" in line for line in calls)
    assert b"(INJECTED)" in calls[-1]
    assert _names(published) == []


def test_a_directory_that_cannot_be_synchronised_refuses_beside_the_finished_report(
    tmp_path: Path, actual_strace: Path
) -> None:
    """After the exchange the report stands whole; a failed synchronisation still refuses.

    The child synchronises the reservation's second file, the staged report and then the
    directory; the kernel refuses the third.

    Parameters
    ----------
    tmp_path : Path
        Owned directory.
    actual_strace : Path
        The pinned strace.
    """
    published = tmp_path / "published"
    published.mkdir()
    trace = tmp_path / "native.trace"
    command = [str(actual_strace), "-f", "-qq", "-y", "-o", str(trace), "-e", "signal=none"]
    command += ["-e", "trace=fsync", "-e", "inject=fsync:error=EIO:when=3"]
    command += source_python("-B", "-c", _PUBLISH, str(published / "report.json"))
    result = subprocess.run(
        command,
        cwd=_SOURCE_ROOT,
        env=_environment(tmp_path),
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stderr) == (0, b"")
    assert result.stdout.startswith(b"publish ")
    calls = traced_calls(trace)
    assert len(calls) == 3 and b"(INJECTED)" in calls[-1]
    assert f"<{published}>".encode() in calls[-1]
    assert _names(published) == ["report.json"]
    assert (published / "report.json").read_bytes() == b"the report"


def test_another_writer_s_file_survives_when_it_cannot_be_put_back(
    tmp_path: Path, actual_strace: Path
) -> None:
    """If the kernel refuses to restore a replaced reservation, neither file is deleted.

    The child replaces its reservation as another writer would. Its third ``renameat2`` call,
    which puts that file back, is refused. The other writer's bytes then stay under the staging
    name beside the report, and the publication refuses.

    Parameters
    ----------
    tmp_path : Path
        Owned directory.
    actual_strace : Path
        The pinned strace.
    """
    published = tmp_path / "published"
    published.mkdir()
    trace = tmp_path / "native.trace"
    command = [str(actual_strace), "-f", "-qq", "-o", str(trace), "-e", "signal=none"]
    command += ["-e", "trace=renameat2", "-e", "inject=renameat2:error=EIO:when=3"]
    command += source_python("-B", "-c", _PUBLISH, str(published / "report.json"), "another writer")
    result = subprocess.run(
        command,
        cwd=_SOURCE_ROOT,
        env=_environment(tmp_path),
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stderr) == (0, b"")
    assert result.stdout.startswith(b"publish ")
    calls = traced_calls(trace)
    assert len(calls) == 3 and b"(INJECTED)" in calls[-1]
    staged, report = _names(published)
    assert staged.startswith(".emt-report-") and report == "report.json"
    assert (published / staged).read_bytes() == b"another writer"
    assert (published / report).read_bytes() == b"the report"


def _self_bound_arguments(case: SelfBoundInputs, report: Path) -> tuple[str, ...]:
    """Return the interpreter arguments of one whole ``verify-self-bound`` command.

    Parameters
    ----------
    case : SelfBoundInputs
        The complete inputs.
    report : Path
        The requested report file.

    Returns
    -------
    tuple of str
        The arguments.
    """
    return (
        *("-B", "-m", "evidence_manifest_toolkit", "verify-self-bound"),
        *("--declaration", str(case.declaration_path), "--content", str(case.content)),
        *("--schema-id", case.schema_id, "--registry", str(case.registry)),
        *("--objects", str(case.objects), "--limits", str(case.limits)),
        *("--request", str(case.request), "--report", str(report)),
    )


def test_a_file_system_without_the_exchange_refuses_before_anything_is_captured(
    tmp_path: Path, actual_strace: Path
) -> None:
    """The whole command ends at the reservation: no record, no request and no report.

    Parameters
    ----------
    tmp_path : Path
        Owned launch directory.
    actual_strace : Path
        The pinned strace.
    """
    case = self_bound_inputs(
        tmp_path, rate=QUALIFIED, declared_checks=dict.fromkeys(CHECK_IDS, "pass")
    )
    before = _names(case.objects)
    report = tmp_path / "report.json"
    trace = tmp_path / "native.trace"
    command = [str(actual_strace), "-f", "-qq", "-o", str(trace), "-e", "signal=none"]
    command += ["-e", "trace=renameat2,linkat", "-e", "inject=renameat2:error=EINVAL:when=1"]
    command += source_python(*_self_bound_arguments(case, report))
    result = subprocess.run(
        command,
        cwd=_SOURCE_ROOT,
        env=_environment(tmp_path),
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    (reason,) = json.loads(result.stdout)["reasons"]
    assert (result.returncode, reason["code"], reason["detail"], result.stderr) == (
        4,
        "configuration_error",
        "Native publication is unavailable.",
        b"",
    )
    (call,) = traced_calls(trace)
    assert b"RENAME_EXCHANGE" in call and b"(INJECTED)" in call
    assert _names(case.objects) == before
    assert not case.request.exists() and not report.exists()
    assert not list(tmp_path.glob(".emt-report-*"))


def test_another_writer_meets_a_held_report_and_its_equal_record_counts_as_present(
    tmp_path: Path, actual_strace: Path
) -> None:
    """While the command stores its records, its report name is taken and an equal record is one.

    strace stops the command behind the synchronisation of its first staged record, which is
    its second synchronisation: the first one belongs to the report's name. The test then tries
    to create the report and links the same record under its digest, in one step, as another
    launch would do it. The attempt is refused, the command ends as without the other writer,
    and the other writer's record stays the one in the store.

    Parameters
    ----------
    tmp_path : Path
        Owned launch directory.
    actual_strace : Path
        The pinned strace.
    """
    case = self_bound_inputs(
        tmp_path,
        rate=QUALIFIED,
        declared_checks=dict.fromkeys(CHECK_IDS, "pass"),
        evidence={"whole_source_match": [{"role": "annual_ntp_reply"}, {"role": "profile"}]},
    )
    report = tmp_path / "report.json"
    trace = tmp_path / "native.trace"
    command = [str(actual_strace), "-f", "--kill-on-exit", "-o", str(trace)]
    command += ["-e", "trace=fsync,linkat", "-e", "inject=fsync:signal=SIGSTOP:when=2"]
    command += source_python(*_self_bound_arguments(case, report))
    with subprocess.Popen(
        command,
        cwd=_SOURCE_ROOT,
        env=_environment(tmp_path),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        tracee: int | None = None
        try:
            tracee = await_stop(process, trace, "The command never staged a record.")
            (staged,) = case.objects.glob(".emt-object-*")
            data = staged.read_bytes()
            with pytest.raises(FileExistsError):
                os.open(report, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            assert report.read_bytes() == b"" and not case.request.exists()
            own = tmp_path / "own-record"
            own.write_bytes(data)
            record = case.objects / hashlib.sha256(data).hexdigest()
            record.hardlink_to(own)
            os.kill(tracee, signal.SIGCONT)
            output, errors = process.communicate(timeout=CHILD_SECONDS)
        finally:
            stop(process, resume=tracee)
    assert (process.returncode, errors) == (0, b"")
    assert report.read_bytes() == output
    assert json.loads(output)["common_eligibility"] == "eligible"
    assert not list(case.objects.glob(".emt-object-*"))
    assert record.samefile(own)
    first = next(line for line in traced_calls(trace) if b"linkat(" in line)
    assert b"EEXIST" in first and record.name.encode() in first


def test_a_refused_launch_removes_its_reservation(tmp_path: Path) -> None:
    """A contradicted declaration refuses, and the report name is free again."""
    case = self_bound_inputs(
        tmp_path, rate=Fraction(1, 1_000_000), declared_checks=dict.fromkeys(CHECK_IDS, "pass")
    )
    report = tmp_path / "report.json"
    with pytest.raises(InputRefused):
        self_bound_command(
            declaration=case.declaration_path,
            content=case.content,
            schema_id=case.schema_id,
            registry=case.registry,
            objects=case.objects,
            limits=case.limits,
            request=case.request,
            report=report,
        )
    assert not report.exists() and not report.is_symlink()
    assert not case.request.exists()
