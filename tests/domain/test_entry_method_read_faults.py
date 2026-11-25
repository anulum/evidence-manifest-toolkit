# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — a packaged entry-observation method the kernel refuses to open

"""Refuse a self-bound launch whose packaged entry-observation method cannot be opened.

The real ``verify-self-bound`` command builds its request and verifies it in its own process,
and opens the packaged ``_native_entry_method.json`` three times, in this order: the launch
reads it to record its identity sources, the installation check reads it among the installed
implementation files, and the native entry binding reads it last. Under the pinned strace,
exactly one of those ``openat`` calls fails with ``EACCES``. The command then exits with status
4 and one configuration reason, writes nothing to standard error and leaves no report:

- the launch's own read reports that the local operation implementation is unavailable;
- the installation check refuses at ``/implementation_ref``;
- the entry binding refuses at its method reference.

The same launch without a fault exits 0, so each refusal is its fault's.
"""

import json
import os
import subprocess
from fractions import Fraction
from pathlib import Path

import pytest
from tests.conftest import actual_strace as actual_strace
from tests.conftest import source_python
from tests.domain.self_bound_inputs import SelfBoundInputs, self_bound_inputs

from evidence_manifest_toolkit._clock_verdict import CHECK_IDS

_SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"
_METHOD = _SOURCE_ROOT / "evidence_manifest_toolkit" / "_native_entry_method.json"
_QUALIFIED = Fraction(15, 1_000_000)
_FAULTS = {
    "launch": ("1", None, "Local operation implementation is unavailable."),
    "installation": ("2", "/implementation_ref", "Invalid local configuration."),
    "entry_binding": (
        "3",
        "/trust/clock_entry_binding/entry_observation_method_ref",
        "Invalid local configuration.",
    ),
}


def _command(case: SelfBoundInputs, report: Path) -> list[str]:
    """Return the whole ``verify-self-bound`` command line of one launch.

    Parameters
    ----------
    case : SelfBoundInputs
        The complete self-bound inputs.
    report : Path
        The requested report file.

    Returns
    -------
    list of str
        The arguments after ``python -m evidence_manifest_toolkit``.
    """
    return [
        "verify-self-bound",
        "--declaration",
        str(case.declaration_path),
        "--content",
        str(case.content),
        "--schema-id",
        case.schema_id,
        "--registry",
        str(case.registry),
        "--objects",
        str(case.objects),
        "--limits",
        str(case.limits),
        "--request",
        str(case.request),
        "--report",
        str(report),
    ]


def _launch(
    prefix: list[str], arguments: list[str], directory: Path
) -> subprocess.CompletedProcess[bytes]:
    """Run the command from the source tree, optionally under a tracing prefix.

    Parameters
    ----------
    prefix : list of str
        The strace command and its options, or nothing.
    arguments : list of str
        The command line after ``python -m evidence_manifest_toolkit``.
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
    command = [*prefix, *source_python("-B", "-m", "evidence_manifest_toolkit", *arguments)]
    return subprocess.run(
        command, cwd=_SOURCE_ROOT, env=environment, capture_output=True, timeout=300, check=False
    )


def test_the_unfaulted_self_bound_launch_exits_0(tmp_path: Path) -> None:
    """Without a fault the same launch verifies its own request and exits 0.

    Parameters
    ----------
    tmp_path : Path
        Owned launch directory.
    """
    case = self_bound_inputs(
        tmp_path, rate=_QUALIFIED, declared_checks=dict.fromkeys(CHECK_IDS, "pass")
    )
    report = tmp_path / "report.json"
    result = _launch([], _command(case, report), tmp_path)
    assert (result.returncode, result.stderr) == (0, b"")
    assert report.read_bytes() == result.stdout


@pytest.mark.parametrize("reader", sorted(_FAULTS))
def test_an_entry_method_that_cannot_be_opened_stops_the_launch(
    tmp_path: Path, actual_strace: Path, reader: str
) -> None:
    """A denied open of the packaged method, at each of its readers, ends the launch with exit 4.

    Parameters
    ----------
    tmp_path : Path
        Owned launch directory.
    actual_strace : Path
        The pinned strace.
    reader : str
        Which of the three reads of the method file is denied.
    """
    when, pointer, detail = _FAULTS[reader]
    case = self_bound_inputs(
        tmp_path, rate=_QUALIFIED, declared_checks=dict.fromkeys(CHECK_IDS, "pass")
    )
    report = tmp_path / "report.json"
    trace = tmp_path / "native.trace"
    prefix = [str(actual_strace), "-f", "-qq", "-yy", "-s", "256", "-o", str(trace)]
    prefix += ["-P", str(_METHOD), "-e", "trace=openat"]
    prefix += ["-e", f"inject=openat:error=EACCES:when={when}"]
    result = _launch(prefix, _command(case, report), tmp_path)
    reason = {
        "claim_id": None,
        "code": "configuration_error",
        "detail": detail,
        "pointer": pointer,
        "subject_digest": None,
    }
    expected = json.dumps(
        {"operation": "verify-self-bound", "reasons": [reason]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    assert (result.returncode, result.stdout, result.stderr) == (4, expected, b"")
    injected = [line for line in trace.read_bytes().splitlines() if b"(INJECTED)" in line]
    assert len(injected) == 1
    assert str(_METHOD).encode() in injected[0] and b"EACCES" in injected[0]
    assert not report.exists()
