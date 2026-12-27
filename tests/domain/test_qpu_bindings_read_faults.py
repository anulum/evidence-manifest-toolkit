# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — packaged QPU bindings the kernel refuses to open or read

"""Refuse to seal when the packaged QPU source bindings cannot be opened or read whole.

A seal whose caller registry selects the QPU successor cohort reads the packaged
``_qpu_registry_bindings.json`` once. Under the pinned strace, that file's one ``openat``
fails with ``EACCES``, or its first ``read`` returns end of file. Either way the real seal
process exits with status 4 and one configuration reason at the registry entries, writes
nothing to standard error and leaves no output directory. The same command without a fault
seals, so each refusal is the fault's.
"""

import json
import os
import subprocess
from dataclasses import asdict
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS, source_python, traced_calls
from tests.conftest import actual_strace as actual_strace
from tests.domain.test_cli_qpu_reference_sources import _materialise_store
from tests.domain.test_qpu_reference_closure_sources import _canonical, _whole_report_sources
from tests.domain.test_qpu_registry_sources import _construction_sources
from tests.domain.test_verification_report_sources import _array, _mapping, _object

_SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"
_BINDINGS = _SOURCE_ROOT / "evidence_manifest_toolkit" / "_qpu_registry_bindings.json"
_SCHEMA = "qpu_result_pack.verification.v1"
_FAULTS = {
    "open-denied": ("trace=openat", "inject=openat:error=EACCES", b"EACCES"),
    "read-at-end": ("trace=read", "inject=read:retval=0", b"= 0 (INJECTED)"),
}


def _seal_arguments(directory: Path) -> list[str]:
    """Write a complete QPU seal input and return its explicit seal arguments.

    Parameters
    ----------
    directory : Path
        Owned directory for the sources, the object store and the caller files.

    Returns
    -------
    list of str
        The ``seal`` arguments, with ``out`` under ``directory`` as the requested output.
    """
    sources = directory / "source-inputs"
    sources.mkdir()
    registry, limits, _ = _construction_sources()
    report, population, snapshot, _ = _whole_report_sources(sources)
    reason = _object(_array(report["reasons"])[0])
    report["reasons"] = [dict(reason, subject_ref=dict(snapshot.to_mapping()))]
    objects = directory / "objects"
    _materialise_store(population, objects)
    content = directory / "content.json"
    content.write_bytes(_canonical(report))
    registry_path = directory / "registry.json"
    registry_path.write_bytes(_canonical(_mapping(registry)))
    limits_path = directory / "limits.json"
    limits_path.write_bytes(_canonical(asdict(limits)))
    return [
        "seal",
        "--content",
        str(content),
        "--schema-id",
        _SCHEMA,
        "--registry",
        str(registry_path),
        "--limits",
        str(limits_path),
        "--objects",
        str(objects),
        "--output",
        str(directory / "out"),
    ]


def _seal(command: list[str], directory: Path) -> subprocess.CompletedProcess[bytes]:
    """Run one seal command from the source tree with an owned temporary directory.

    Parameters
    ----------
    command : list of str
        The complete command, with or without the strace prefix.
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


def test_the_unfaulted_qpu_seal_publishes(tmp_path: Path) -> None:
    """Without a fault the same QPU seal command succeeds and publishes its output.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    """
    arguments = _seal_arguments(tmp_path)
    result = _seal(source_python("-B", "-m", "evidence_manifest_toolkit", *arguments), tmp_path)
    assert (result.returncode, result.stderr) == (0, b"")
    assert (tmp_path / "out").is_dir()


@pytest.mark.parametrize("fault", sorted(_FAULTS))
def test_unreadable_qpu_bindings_stop_the_seal(
    tmp_path: Path, actual_strace: Path, fault: str
) -> None:
    """A denied open, or a read at end of file, of the bindings ends the seal as a fault.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    fault : str
        The injected fault.
    """
    trace_filter, injection, mark = _FAULTS[fault]
    arguments = _seal_arguments(tmp_path)
    trace = tmp_path / "native.trace"
    command = [str(actual_strace), "-f", "-qq", "-yy", "-s", "256", "-o", str(trace)]
    command += ["-P", str(_BINDINGS), "-e", trace_filter, "-e", injection]
    command += source_python("-B", "-m", "evidence_manifest_toolkit", *arguments)
    result = _seal(command, tmp_path)
    reason = {
        "claim_id": None,
        "code": "configuration_error",
        "detail": "Invalid local configuration.",
        "pointer": "/registry/entries",
        "subject_digest": None,
    }
    expected = json.dumps(
        {"operation": "seal", "reasons": [reason]}, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    assert (result.returncode, result.stdout, result.stderr) == (4, expected, b"")
    injected = [line for line in traced_calls(trace) if b"(INJECTED)" in line]
    assert len(injected) == 1
    assert str(_BINDINGS).encode() in injected[0] and mark in injected[0]
    assert not (tmp_path / "out").exists()
