# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — packaged schemas the kernel refuses to open

"""Refuse to seal when the kernel refuses to open a packaged common schema.

The real unsigned ``seal`` process reads its packaged common schemas from the installed
package. Under the pinned strace, the one ``openat`` of the registry snapshot schema, or of
the manifest schema, fails with ``EACCES``. The process exits with status 4 and one
configuration reason at the registry entries, writes nothing to standard error and leaves no
output directory.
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
_SCHEMAS = _SOURCE_ROOT / "evidence_manifest_toolkit" / "_schemas"


def _seal_with_denied_open(
    strace: Path, directory: Path, schema: Path
) -> tuple[subprocess.CompletedProcess[bytes], list[bytes]]:
    """Run the original unsigned seal command with one packaged schema's open denied.

    Parameters
    ----------
    strace : Path
        The pinned strace.
    directory : Path
        Owned command directory, whose ``out`` is the requested output.
    schema : Path
        The packaged schema whose ``openat`` fails.

    Returns
    -------
    tuple
        The completed process and the traced lines.
    """
    arguments = _inputs(_source("seal-unsigned-whole-fixture"), directory)
    trace = directory / "native.trace"
    command = [str(strace), "-f", "-qq", "-yy", "-s", "256", "-o", str(trace)]
    command += ["-P", str(schema), "-e", "trace=openat", "-e", "inject=openat:error=EACCES"]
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


@pytest.mark.parametrize("name", ("registry_snapshot.json", "manifest.json"))
def test_a_packaged_schema_that_cannot_be_opened_stops_sealing(
    tmp_path: Path, actual_strace: Path, name: str
) -> None:
    """A denied open of a packaged common schema ends the seal as a configuration fault.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    actual_strace : Path
        The pinned strace.
    name : str
        The packaged schema whose open is denied.
    """
    schema = _SCHEMAS / name
    result, lines = _seal_with_denied_open(actual_strace, tmp_path, schema)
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
    injected = [line for line in lines if b"(INJECTED)" in line]
    assert len(injected) == 1
    assert str(schema).encode() in injected[0] and b"EACCES" in injected[0]
    assert not (tmp_path / "out").exists()
