# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance

"""Independent finite repository fixtures and actual public-command invocation."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext, suppress
from pathlib import Path
from typing import cast

import pytest
from coverage import Coverage

from local_scaffold.inputs import Json
from tests.domain.ntp_sample_precondition import gate_session

SOURCE = Path(__file__).resolve().parents[1]
CHILD_SECONDS = 600
"""Seconds after which a child process counts as hung; the limit does not measure speed."""
_STOPPED = b"--- stopped by SIGSTOP ---"
_ADMISSION_PUBLISHERS = frozenset({"static_security"})
_ADMISSION_READERS = frozenset({"dependency_alignment", "preflight"})


def pytest_configure() -> None:
    """Take the default interrupt handler, so that the children of the tests start with it.

    A shell starts a background command with SIGINT ignored, and a child would inherit that.
    """
    signal.signal(signal.SIGINT, signal.default_int_handler)


def pytest_collection_finish(session: pytest.Session) -> None:
    """Wait once for a usable host NTP sample when this process collected modules needing one.

    An xdist worker never waits or exits here: its controller does, before any test runs.
    """
    if not hasattr(session.config, "workerinput"):
        gate_session(Path(str(item.path)) for item in session.items)


@pytest.hookimpl(optionalhook=True)
def pytest_xdist_node_collection_finished(node: object, ids: list[str]) -> None:
    """On the xdist controller, wait once for a usable host NTP sample for the collected tests."""
    gate_session(SOURCE / nodeid.split("::", 1)[0] for nodeid in ids)


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    """Retain actual per-case timings even when the complete native leaf times out."""
    worker = os.environ.get("PYTEST_XDIST_WORKER", "controller")
    directory = SOURCE / ".tool-cache/test-event-times"
    assert not directory.is_symlink()
    directory.mkdir(exist_ok=True)
    path = directory / (worker + "-" + str(os.getpid()) + ".jsonl")
    assert not path.is_symlink()
    value = {
        "nodeid": report.nodeid,
        "phase": report.when,
        "duration_seconds": report.duration,
        "outcome": report.outcome,
        "worker": worker,
        "native_pid": os.getpid(),
    }
    with path.open("a") as stream:
        stream.write(json.dumps(value, sort_keys=True) + "\n")


def source_python(*arguments: str, executable: str | None = None) -> list[str]:
    """Trace every owned Python child; retain raw unrelated control processes."""
    python = executable or sys.executable
    if Coverage.current() is None:
        return [python, *arguments]
    flags: list[str] = []
    remaining = list(arguments)
    while remaining[0] in ("-I", "-S", "-B"):
        flags.append(remaining.pop(0))
    if remaining[0] == "-c":
        program = remaining[1].encode()
        directory = SOURCE / ".tool-cache/test-source-programs"
        directory.mkdir(exist_ok=True)
        script = directory / (hashlib.sha256(program).hexdigest() + ".py")
        try:
            with script.open("xb") as stream:
                stream.write(program)
        except FileExistsError:
            assert script.read_bytes() == program
        remaining = [str(script), *remaining[2:]]
    launcher = """import os,pathlib,runpy,sys
from coverage import Coverage,CoverageData
configuration=sys.argv[1]
arguments=sys.argv[2:]
root=pathlib.Path(configuration).parent
settings=Coverage(config_file=configuration)
names=settings.get_option('run:source')
data_file=os.environ.get('COVERAGE_FILE') or str(root/settings.get_option('run:data_file'))
directory=pathlib.Path.cwd().resolve()
copies=set() if directory.is_relative_to(root) and not directory.is_relative_to(root/'.tool-cache') else {directory}
if arguments[0]!='-m':
    script=pathlib.Path(arguments[0]).resolve()
    copies.update(p for p in script.parents if (p/'pyproject.toml').is_file())
copies=[copy for copy in copies if not root.is_relative_to(copy)]
copies.sort(key=lambda copy:len(copy.parts),reverse=True)
source=[str(base/name) for base in (root,*copies) for name in names if (base/name).is_dir()]
class Measured(Coverage):
    def save(self):
        measured=self.get_data()
        merged=CoverageData(basename=data_file,suffix=True)
        for name in measured.measured_files():
            path=pathlib.Path(name)
            copy=next((copy for copy in copies if path.is_relative_to(copy)),None)
            target=path if copy is None else root/path.relative_to(copy)
            if copy is not None:
                try:
                    same=target.read_bytes()==path.read_bytes()
                except OSError:
                    same=False
                if not same:
                    continue
            if measured.has_arcs():
                merged.add_arcs({str(target):measured.arcs(name) or []})
            else:
                merged.add_lines({str(target):measured.lines(name) or []})
        merged.write()
coverage=Measured(config_file=configuration,data_file=None,source=source)
coverage.set_option('run:data_file',data_file)
coverage.set_option('run:disable_warnings',['no-data-collected'])
coverage.start()
try:
    if arguments[0]=='-m':
        sys.argv=[arguments[1],*arguments[2:]]
        runpy.run_module(arguments[1],run_name='__main__',alter_sys=True)
    else:
        script=pathlib.Path(arguments[0]).resolve()
        sys.path.insert(0,str(script.parent))
        sys.argv=[str(script),*arguments[1:]]
        runpy.run_path(script,run_name='__main__')
finally:
    coverage.stop()
    coverage.save()
"""
    return [python, *flags, "-c", launcher, str(SOURCE / "pyproject.toml"), *remaining]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """Copy actual owned inputs and initialise a genuine isolated local Git tree."""
    target = tmp_path / "repository"
    shutil.copytree(
        SOURCE,
        target,
        ignore=shutil.ignore_patterns(
            ".git",
            ".venv",
            ".tool-cache",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
        ),
    )
    cache = target / ".tool-cache/security"
    cache.mkdir(parents=True)
    shutil.copyfile(SOURCE / ".tool-cache/security/pip-audit.json", cache / "pip-audit.json")
    subprocess.run(["git", "init", "--quiet", "-b", "main", str(target)], check=True)
    return target


@contextmanager
def admission_lease(*, exclusive: bool) -> Iterator[None]:
    """Serialise this checkout's trusted admission store between test workers.

    Guards run from this checkout share its one admission store, whose own lease never
    waits: a publication while another process reads or publishes refuses as unavailable,
    by design. A test that runs such a guard first holds this blocking lease, exclusive for
    a publication and shared for a reading, so no test meets another test's store lease.

    Parameters
    ----------
    exclusive : bool
        Whether the guard publishes to the store rather than only reading it.

    Yields
    ------
    None
        While the lease is held.
    """
    lock = SOURCE / ".tool-cache/security-admission-tests.lock"
    assert not lock.is_symlink()
    with lock.open("a+b") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def guard_lease(gate: str) -> AbstractContextManager[None]:
    """Return the admission lease that a run of one of this checkout's guards needs.

    Parameters
    ----------
    gate : str
        The guard.

    Returns
    -------
    AbstractContextManager
        An exclusive lease for a publishing guard, a shared one for a reading guard, and
        none for a guard that never opens the store.
    """
    if gate in _ADMISSION_PUBLISHERS:
        return admission_lease(exclusive=True)
    if gate in _ADMISSION_READERS:
        return admission_lease(exclusive=False)
    return nullcontext()


def run_guard(gate: str, root: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    """Invoke the actual fixed public script with real native process semantics."""
    filename = "preflight.py" if gate == "preflight" else "check_" + gate + ".py"
    with guard_lease(gate):
        return subprocess.run(
            source_python(
                str(SOURCE / "tools" / filename),
                "--root",
                str(root),
                "--json",
                *arguments,
            ),
            cwd=SOURCE,
            capture_output=True,
            timeout=CHILD_SECONDS,
        )


def payload(result: subprocess.CompletedProcess[bytes], expected: int) -> dict[str, Json]:
    """Assert complete native/report agreement and safe deterministic wire shape."""
    assert result.returncode == expected, (result.stdout, result.stderr)
    assert not result.stderr, result.stderr
    value = cast(dict[str, Json], json.loads(result.stdout))
    assert set(value) == {
        "report_schema",
        "gate",
        "scope",
        "status",
        "exit_code",
        "reasons",
        "checks",
    }
    assert value["exit_code"] == expected
    assert value["status"] == {0: "passed", 2: "refused", 3: "unavailable", 4: "invalid"}[expected]
    assert value["report_schema"] == "emt.local-scaffold-guard-report.v1"
    assert result.stdout.endswith(b"\n")
    assert len(result.stdout) <= 524288
    return value


def change(root: Path, name: str, path: tuple[str, ...], replacement: Json) -> None:
    """Change one independently chosen actual JSON input, preserving valid encoding."""
    filename = root / name
    value = cast(dict[str, Json], json.loads(filename.read_bytes()))
    current = value
    for key in path[:-1]:
        child = current[key]
        assert isinstance(child, dict)
        current = child
    current[path[-1]] = replacement
    filename.write_text(json.dumps(value, ensure_ascii=True, sort_keys=True) + "\n")


def snapshots(root: Path) -> dict[str, bytes]:
    """Retain every original owned file's actual bytes for read-only assertions."""
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
        and not any(
            part in (".git", ".tool-cache", "__pycache__") for part in path.relative_to(root).parts
        )
    }


def traced_calls(trace: Path) -> list[bytes]:
    """Read a record of strace, with every call on one line.

    With ``-f`` strace splits a call when another traced process reports before the call ends:
    first ``call(arguments <unfinished ...>``, later ``<... call resumed>`` with the rest. Here the
    rest joins the first part, at the place where the call began. A call without its end keeps its
    ``<unfinished ...>``, and a rest whose beginning was not recorded stays as it is. Strace fills
    the process number up to five characters; here exactly one space follows it.

    Parameters
    ----------
    trace : Path
        The record; one that strace has not created yet holds no call.

    Returns
    -------
    list[bytes]
        The lines in order.
    """
    lines: list[bytes] = []
    unfinished: dict[bytes, int] = {}
    for padded in trace.read_bytes().splitlines() if trace.exists() else []:
        line = re.sub(rb"^(\d+) +", rb"\1 ", padded)
        process = line.split(b" ", 1)[0]
        rest = re.match(rb"\d+ <\.\.\. \w+ resumed>(.*)", line)
        if rest and process in unfinished:
            place = unfinished.pop(process)
            lines[place] = lines[place].removesuffix(b" <unfinished ...>") + rest[1]
            continue
        if line.endswith(b" <unfinished ...>"):
            unfinished[process] = len(lines)
        lines.append(line)
    return lines


def traced_lines(trace: Path) -> list[str]:
    """Read a record of strace as text, with every call on one line; see `traced_calls`."""
    return [line.decode() for line in traced_calls(trace)]


def stop(
    process: subprocess.Popen[bytes],
    *,
    group: bool = False,
    resume: int | None = None,
) -> None:
    """Kill a native child that is still running, reap it and close its pipes.

    An open pipe is reported as a warning in a later test, which then fails for this one.

    Parameters
    ----------
    process : subprocess.Popen[bytes]
        Child the test started; one that already exited is only reaped.
    group : bool
        Kill the child's whole process group, for a child started in its own session.
    resume : int | None
        A stopped traced process to continue first, so the kill is not held by its stop.
    """
    if process.poll() is None:
        if resume is not None:
            with suppress(ProcessLookupError):
                os.kill(resume, signal.SIGCONT)
        if group:
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    process.wait(timeout=CHILD_SECONDS)
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            stream.close()


@contextmanager
def held_process(identifier: int) -> Iterator[None]:
    """Stop a process while the test changes what it reads next, then let it go on.

    Parameters
    ----------
    identifier : int
        The process, which at this time waits for one of its own children.
    """
    os.kill(identifier, signal.SIGSTOP)
    try:
        yield
    finally:
        os.kill(identifier, signal.SIGCONT)


def await_stop(process: subprocess.Popen[bytes], trace: Path, message: str) -> int:
    """Wait until an injected SIGSTOP holds a traced process, and name that process.

    With ``inject=CALL:signal=SIGSTOP`` strace lets the call run and stops the process behind it.
    The process waits there until the test sends SIGCONT. A change in between needs no time
    window, so a slow disk cannot make it late.

    Parameters
    ----------
    process : subprocess.Popen[bytes]
        The running strace.
    trace : Path
        Its record.
    message : str
        Failure stated when no stop is recorded in time.

    Returns
    -------
    int
        Identifier of the stopped process.
    """
    stopped: list[int] = []

    def reached() -> bool:
        """Read the recorded stop."""
        lines = traced_lines(trace)
        stopped[:] = [
            int(line.split()[0]) for line in lines if "--- stopped by SIGSTOP ---" in line
        ]
        assert stopped or process.poll() is None, lines
        return bool(stopped)

    poll_until(reached, message, seconds=CHILD_SECONDS)
    return stopped[0]


def advance(
    process: subprocess.Popen[bytes], trace: Path, meet: Callable[[list[bytes], int], None]
) -> None:
    """Show a test every injected stop of a traced program until the program ends.

    With ``inject=CALL:signal=SIGSTOP`` strace stops a process behind every such call. The test
    acts while the process stands there, so it needs no time window; then the process goes on.

    Parameters
    ----------
    process : subprocess.Popen[bytes]
        The running strace.
    trace : Path
        Its record.
    meet : Callable[[list[bytes], int], None]
        Receives the recorded lines and the identifier of the stopped process.
    """
    passed = 0

    def ended() -> bool:
        """Pass every stop that is new in the record."""
        nonlocal passed
        last = process.poll() is not None
        lines = traced_calls(trace)
        stops = [int(line.split()[0]) for line in lines if line.endswith(_STOPPED)]
        for stopped in stops[passed:]:
            meet(lines, stopped)
            os.kill(stopped, signal.SIGCONT)
            passed += 1
        return last

    poll_until(ended, "The traced program did not end.", seconds=CHILD_SECONDS, interval=0.01)


def parent_process(process: int) -> int:
    """Read which process started another one that still runs.

    Parameters
    ----------
    process : int
        Identifier of the running child.

    Returns
    -------
    int
        Identifier of its parent.
    """
    return int((Path("/proc") / str(process) / "stat").read_text().rsplit(") ", 1)[1].split()[1])


def restore(held: Path, original: Path, *, replace: bool = False) -> None:
    """Move a held original back after an interrupted test.

    Parameters
    ----------
    held : Path
        Where the test moved the original; nothing happens when it is absent.
    original : Path
        The original's own path.
    replace : bool
        Remove what the test put in the original's place first.
    """
    if held.exists():
        if replace:
            original.unlink()
        held.rename(original)


def poll_until(
    step: Callable[[], bool], message: str, *, seconds: float, interval: float = 0.001
) -> None:
    """Repeat a step until it reports completion, failing after a native deadline.

    Parameters
    ----------
    step : Callable[[], bool]
        Observes the native event and acts on it, returning True once it has.
    message : str
        Failure stated when the event is not observed in time.
    seconds : float
        Deadline, measured on the monotonic clock.
    interval : float
        Pause between observations.

    Raises
    ------
    AssertionError
        Raised with ``message`` when the step has not completed by the deadline.
    """
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if step():
            return
        time.sleep(interval)
    raise AssertionError(message)


def closed_stdout(gate: str, root: Path) -> int:
    """Close an actual pipe consumer before the real guard attempts report output."""
    filename = "preflight.py" if gate == "preflight" else "check_" + gate + ".py"
    reader, writer = os.pipe()
    os.close(reader)
    try:
        result = subprocess.run(
            source_python(
                str(SOURCE / "tools" / filename),
                "--root",
                str(root),
                "--json",
                "--unknown-private-sentinel",
            ),
            cwd=SOURCE,
            stdout=writer,
            stderr=subprocess.PIPE,
            timeout=CHILD_SECONDS,
        )
    finally:
        os.close(writer)
    assert b"private-sentinel" not in result.stderr
    return result.returncode


@pytest.fixture
def audited_clone(root: Path) -> Path:
    """Copy genuine original local admission objects into a distinct owned installation."""
    source = SOURCE / ".tool-cache/security-admissions"
    target = root / ".tool-cache/security-admissions"
    target.mkdir()
    with admission_lease(exclusive=False):
        shutil.copytree(source / "objects", target / "objects")
        shutil.copyfile(source / "HEAD.json", target / "HEAD.json")
        shutil.copyfile(source / "admission.lock", target / "admission.lock")
    return root


def clone_dependency(root: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    """Exercise the cloned real implementation so its actual installation owns its store."""
    return subprocess.run(
        source_python(
            str(root / "tools/check_dependency_alignment.py"),
            "--root",
            str(root),
            "--json",
            *arguments,
        ),
        cwd=root,
        capture_output=True,
        timeout=CHILD_SECONDS,
    )


def adverse_audit_receipt(root: Path, changes: dict[str, Json]) -> None:
    """Publish only an explicitly adverse owned fixture, never a synthetic passing receipt."""
    store = root / ".tool-cache/security-admissions"
    head = cast(dict[str, Json], json.loads((store / "HEAD.json").read_bytes()))
    selector = head["receipt_sha256"]
    assert isinstance(selector, str)
    receipt = cast(
        dict[str, Json], json.loads((store / "objects" / (selector + ".json")).read_bytes())
    )
    assert changes and any(
        type(receipt.get(key)) is not type(value) or receipt.get(key) != value
        for key, value in changes.items()
    )
    receipt["installation_sha256"] = hashlib.sha256(
        b"emt.trusted-installation.v1\0" + str(root.resolve()).encode()
    ).hexdigest()
    receipt.update(changes)
    data = (json.dumps(receipt, sort_keys=True) + "\n").encode()
    new_selector = hashlib.sha256(data).hexdigest()
    (store / "objects" / (new_selector + ".json")).write_bytes(data)
    head["receipt_sha256"] = new_selector
    (store / "HEAD.json").write_text(json.dumps(head) + "\n")


@pytest.fixture(scope="module")
def actual_strace() -> Path:
    """Require the genuine pinned Ubuntu fixture; absence never simulates success."""
    base = SOURCE / ".tool-cache/native-fixtures/strace-6.8-0ubuntu2"
    executable = base / "extracted/usr/bin/strace"
    if not executable.is_file():
        pytest.exit("Required native strace fixture is unavailable.", returncode=3)
    assert not any(path.is_symlink() for path in (executable, *executable.parents[:-1]))
    assert hashlib.sha256(executable.read_bytes()).hexdigest() == (
        "28f957c227012de0b18d1bd7fff2d396cb693ea60ed8013be68de071e84b5001"
    )
    copyright_file = base / "extracted/usr/share/doc/strace/copyright"
    assert hashlib.sha256(copyright_file.read_bytes()).hexdigest() == (
        "40e4ca01654c733c06fabee65168da4c177117b1bd084f3a752bc8a989736e04"
    )
    version = subprocess.run(
        [str(executable), "--version"], capture_output=True, timeout=CHILD_SECONDS, check=True
    )
    assert b"strace -- version 6.8" in version.stdout
    return executable
