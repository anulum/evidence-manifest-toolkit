# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the bound of the shared toolkit child in the command tests

"""Bound the toolkit child that the command tests start through the shared runner.

The runner in ``test_cli_evidence_sources`` starts each toolkit command as its own process and
kills it when its bound passes. By default the bound is the whole-process bound the repository
gives public-process runs, 120 seconds, so host load cannot turn a fault test into a timeout,
and nothing runs in front of the command. A real child that never ends, started through the
same runner with a short bound, is killed when that bound passes: the runner raises
``TimeoutExpired`` within about a second of the bound, and the child's process no longer exists.
"""

import inspect
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from tests.domain.test_cli_evidence_sources import _CHILD_SECONDS, _run

_HANG = (
    "import os, pathlib, sys, time; "
    "pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(3600)"
)


def test_the_shared_child_runs_alone_under_the_whole_process_bound() -> None:
    """By default nothing runs in front of the command, and the bound is 120 seconds."""
    parameters = inspect.signature(_run).parameters
    assert parameters["prefix"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["timeout"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["prefix"].default == ()
    assert parameters["timeout"].default == _CHILD_SECONDS == 120.0


def test_a_child_that_never_ends_is_killed_at_its_bound(tmp_path: Path) -> None:
    """A real hanging child is killed when its bound passes, and its process is gone.

    Parameters
    ----------
    tmp_path : Path
        Owned temporary directory.
    """
    bound = 3.0
    record = tmp_path / "child.pid"
    prefix = [sys.executable, "-c", _HANG, str(record)]
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        _run(["--version"], tmp_path, prefix=prefix, timeout=bound)
    elapsed = time.monotonic() - started
    assert bound <= elapsed < bound + 1.0
    child = int(record.read_text(encoding="ascii"))
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)
