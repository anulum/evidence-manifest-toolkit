# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the bound of the shared toolkit child in the command tests

"""Bound the toolkit child that the command tests start through the shared runner.

The runner in ``test_cli_evidence_sources`` starts each toolkit command as its own process and
kills it when its bound passes. By default the bound is that of every child of the suite, which
only ends a child that hangs, so host load cannot turn a fault test into a timeout, and nothing
runs in front of the command. A real child that never ends, started through the same runner with
a short bound, is killed when that bound passes: the runner raises ``TimeoutExpired``, and the
child's process no longer exists.
"""

import inspect
import os
import subprocess
import time
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS
from tests.domain.test_cli_evidence_sources import _CHILD_SECONDS, _run

_HANG = 'printf %s "$$" > "$1"; exec sleep 3600'


def test_the_shared_child_runs_alone_under_the_whole_process_bound() -> None:
    """By default nothing runs in front of the command, and the bound is that of the suite."""
    parameters = inspect.signature(_run).parameters
    assert parameters["prefix"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["timeout"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["prefix"].default == ()
    assert parameters["timeout"].default == _CHILD_SECONDS == CHILD_SECONDS


def test_a_child_that_never_ends_is_killed_at_its_bound(tmp_path: Path) -> None:
    """A real hanging child is killed when its bound passes, and its process is gone.

    Parameters
    ----------
    tmp_path : Path
        Owned temporary directory.
    """
    bound = 10.0
    record = tmp_path / "child.pid"
    prefix = ["/bin/sh", "-c", _HANG, "sh", str(record)]
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        _run(["--version"], tmp_path, prefix=prefix, timeout=bound)
    elapsed = time.monotonic() - started
    assert bound <= elapsed < _CHILD_SECONDS
    child = int(record.read_text(encoding="ascii"))
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)
