# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the command line's content and limits input files

"""Refuse a content or limits input file of the command line that cannot be read or bounded.

The real ``verify`` process reads its content file within the caller's JSON bound and its
limits file before any other input. Each case changes one of the two files of the original
command: absent, a directory, larger than the bound, or not JSON. Each run exits with the
fixed status of its reason and writes no report.
"""

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS, source_python
from tests.domain.test_cli_evidence_sources import _inputs, _source

_SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"


def _transport(code: str, detail: str, pointer: str | None) -> bytes:
    """Return the exact standard output of one verify refusal.

    Parameters
    ----------
    code : str
        The reason code.
    detail : str
        The fixed detail.
    pointer : str or None
        The configuration pointer, if any.

    Returns
    -------
    bytes
        The expected standard output.
    """
    reason = {
        "claim_id": None,
        "code": code,
        "detail": detail,
        "pointer": pointer,
        "subject_digest": None,
    }
    return json.dumps(
        {"operation": "verify", "reasons": [reason]}, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def _option(arguments: list[str], name: str) -> Path:
    """Return the path given to one option of the command.

    Parameters
    ----------
    arguments : list of str
        The command's arguments.
    name : str
        The option.

    Returns
    -------
    Path
        Its path.
    """
    return Path(arguments[arguments.index(name) + 1])


def _content_absent(arguments: list[str]) -> None:
    """Remove the content file.

    Parameters
    ----------
    arguments : list of str
        The command's arguments.
    """
    _option(arguments, "--content").unlink()


def _content_is_a_directory(arguments: list[str]) -> None:
    """Replace the content file with a directory.

    Parameters
    ----------
    arguments : list of str
        The command's arguments.
    """
    content = _option(arguments, "--content")
    content.unlink()
    content.mkdir()


def _content_over_the_bound(arguments: list[str]) -> None:
    """Lower the JSON bound below the content's size, keeping every other limit.

    Parameters
    ----------
    arguments : list of str
        The command's arguments.
    """
    limits = _option(arguments, "--limits")
    value = json.loads(limits.read_bytes())
    value["max_json_bytes"] = _option(arguments, "--content").stat().st_size - 1
    limits.write_bytes(json.dumps(value).encode("ascii"))


def _limits_absent(arguments: list[str]) -> None:
    """Remove the limits file.

    Parameters
    ----------
    arguments : list of str
        The command's arguments.
    """
    _option(arguments, "--limits").unlink()


def _limits_not_json(arguments: list[str]) -> None:
    """Replace the limits file with bytes that are not JSON.

    Parameters
    ----------
    arguments : list of str
        The command's arguments.
    """
    _option(arguments, "--limits").write_bytes(b"{")


_UNREADABLE = ("storage_error", "Input could not be read.", None)


@pytest.mark.parametrize(
    ("change", "status", "reason"),
    (
        (_content_absent, 3, _UNREADABLE),
        (_content_is_a_directory, 3, _UNREADABLE),
        (_content_over_the_bound, 2, ("limit_exceeded", "JSON input refused.", None)),
        (_limits_absent, 3, _UNREADABLE),
        (_limits_not_json, 4, ("configuration_error", "Invalid local configuration.", "/limits")),
    ),
    ids=(
        "content-absent",
        "content-is-a-directory",
        "content-over-the-json-bound",
        "limits-absent",
        "limits-not-json",
    ),
)
def test_an_unreadable_or_unbounded_input_file_is_refused(
    tmp_path: Path,
    change: Callable[[list[str]], None],
    status: int,
    reason: tuple[str, str, str | None],
) -> None:
    """A content or limits file that cannot be read or exceeds its bound is refused.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    change : callable
        The change to one input file.
    status : int
        Expected exit status.
    reason : tuple
        Expected reason code, detail and pointer.
    """
    arguments = _inputs(_source("verify-current-whole-fixture"), tmp_path)
    change(arguments)
    report = tmp_path / "report.json"
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(
        PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(tmp_path), TMP=str(tmp_path), TEMP=str(tmp_path)
    )
    result = subprocess.run(
        source_python("-B", "-m", "evidence_manifest_toolkit", *arguments, "--report", str(report)),
        cwd=_SOURCE_ROOT,
        env=environment,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (status, _transport(*reason), b"")
    assert not report.exists()
