# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — importing the module entry point

"""Import the module entry point without running the command.

``python -m evidence_manifest_toolkit`` runs the command through ``__main__``. Importing that
module by name instead, as a tool that inspects the package does, must run nothing: it exits
nowhere, prints nothing and exposes the command's own ``main``, named by its module. The
import runs in a fresh process, so no earlier import in the test session can satisfy it.
"""

import os
import subprocess
from pathlib import Path

from tests.conftest import CHILD_SECONDS, source_python

_SOURCE = Path(__file__).resolve().parents[2] / "src"


def test_importing_the_entry_point_runs_nothing(tmp_path: Path) -> None:
    """A fresh process importing ``evidence_manifest_toolkit.__main__`` runs no command.

    Parameters
    ----------
    tmp_path : Path
        Owned temporary directory for the process.
    """
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(tmp_path))
    program = (
        "import sys\n"
        "assert 'evidence_manifest_toolkit.__main__' not in sys.modules\n"
        "import evidence_manifest_toolkit.__main__ as entry\n"
        "print(entry.main.__module__)\n"
    )
    result = subprocess.run(
        source_python("-B", "-c", program),
        cwd=_SOURCE,
        env=environment,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (
        0,
        b"evidence_manifest_toolkit._cli\n",
        b"",
    )
