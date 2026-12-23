# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — native faults of the sealed directory publication

"""Refuse a sealed directory publication that the kernel does not complete, leaving nothing.

The real unsigned ``seal`` process publishes its output directory with Linux ``renameat2``
and exclusive writes. Under the pinned strace, one kernel call per case fails: the
exchange primitive is unsupported, a probe or the final rename is denied, or a write makes
no progress. Each run exits with its fixed status and one reason, and leaves no output
directory and no staging entry.
"""

import json
import os
import subprocess
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS, source_python, traced_calls
from tests.conftest import actual_strace as actual_strace
from tests.domain.test_cli_evidence_sources import _inputs, _source

_SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"


def _transport(code: str, detail: str) -> bytes:
    """Return the exact standard output of one unlocated seal refusal.

    Parameters
    ----------
    code : str
        The reason code.
    detail : str
        The fixed detail.

    Returns
    -------
    bytes
        The expected standard output.
    """
    reason = {
        "claim_id": None,
        "code": code,
        "detail": detail,
        "pointer": None,
        "subject_digest": None,
    }
    return json.dumps(
        {"operation": "seal", "reasons": [reason]}, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def _seal_under_strace(
    strace: Path, directory: Path, injection: str | None
) -> tuple[subprocess.CompletedProcess[bytes], list[bytes]]:
    """Run the original unsigned seal command under strace, with an optional injection.

    Parameters
    ----------
    strace : Path
        The pinned strace.
    directory : Path
        Owned command directory, whose ``out`` is the requested output.
    injection : str or None
        The strace fault injection.

    Returns
    -------
    tuple
        The completed process and the traced lines.
    """
    arguments = _inputs(_source("seal-unsigned-whole-fixture"), directory)
    trace = directory / "native.trace"
    command = [str(strace), "-f", "-qq", "-yy", "-s", "256", "-o", str(trace)]
    command += ["-e", "trace=renameat2,write"]
    if injection is not None:
        command += ["-e", injection]
    command += source_python(
        "-B", "-m", "evidence_manifest_toolkit", *arguments, "--output", str(directory / "out")
    )
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(
        PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(directory), TMP=str(directory), TEMP=str(directory)
    )
    result = subprocess.run(
        command,
        cwd=_SOURCE_ROOT,
        env=environment,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    return result, traced_calls(trace)


_STORAGE = ("storage_error", "Output could not be stored.")


@pytest.mark.parametrize(
    ("injection", "status", "reason"),
    (
        (
            "inject=renameat2:error=ENOSYS",
            4,
            ("configuration_error", "Native publication is unavailable."),
        ),
        (
            "inject=renameat2:error=EOPNOTSUPP",
            4,
            ("configuration_error", "Native publication is unavailable."),
        ),
        ("inject=renameat2:error=EACCES", 3, _STORAGE),
        ("inject=renameat2:error=EACCES:when=2", 3, _STORAGE),
        ("inject=renameat2:error=EACCES:when=3", 3, _STORAGE),
    ),
    ids=(
        "exchange-unsupported",
        "exchange-not-supported-by-the-filesystem",
        "probe-rename-denied",
        "exclusion-probe-denied",
        "final-rename-denied",
    ),
)
def test_a_failed_rename_publishes_nothing(
    tmp_path: Path, actual_strace: Path, injection: str, status: int, reason: tuple[str, str]
) -> None:
    """A rename the kernel refuses ends the seal with its reason and no output or staging.

    The first two calls are the capability probe; the third publishes the staged directory.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    injection : str
        The injected renameat2 failure.
    status : int
        Expected exit status.
    reason : tuple
        Expected reason code and detail.
    """
    result, lines = _seal_under_strace(actual_strace, tmp_path, injection)
    assert (result.returncode, result.stdout, result.stderr) == (status, _transport(*reason), b"")
    assert len([line for line in lines if b"renameat2(" in line and b"INJECTED" in line]) == 1
    assert not (tmp_path / "out").exists()
    assert not list(tmp_path.glob(".emt-*"))


def test_a_write_without_progress_publishes_nothing(tmp_path: Path, actual_strace: Path) -> None:
    """A staged content write that returns zero ends the seal with a storage refusal.

    A baseline run finds the ordinal of the first write to the staged ``content.json``; the
    fault run makes exactly that write return 0 bytes.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the baseline and the fault run.
    actual_strace : Path
        The pinned strace.
    """
    baseline_directory = tmp_path / "baseline"
    baseline_directory.mkdir()
    baseline, lines = _seal_under_strace(actual_strace, baseline_directory, None)
    assert baseline.returncode == 0 and (baseline_directory / "out/content.json").is_file()
    writes = [line for line in lines if b" write(" in line]
    ordinal = next(index for index, line in enumerate(writes, start=1) if b"/content.json>" in line)
    fault_directory = tmp_path / "fault"
    fault_directory.mkdir()
    result, fault_lines = _seal_under_strace(
        actual_strace, fault_directory, "inject=write:retval=0:when=" + str(ordinal)
    )
    assert (result.returncode, result.stdout, result.stderr) == (3, _transport(*_STORAGE), b"")
    injected = [line for line in fault_lines if b"INJECTED" in line]
    assert len(injected) == 1 and b"/content.json>" in injected[0]
    assert not (fault_directory / "out").exists()
    assert not list(fault_directory.glob(".emt-*"))
