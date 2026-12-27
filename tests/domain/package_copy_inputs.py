# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — an installed package copy with chosen files changed

"""Run a program against a copy of the package in which chosen files differ.

The copy has the source tree's layout, so its unchanged modules are the same files at another
root. The changed files are resources, or a module whose purpose is to be supplied by an
installation.
"""

import os
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path

from tests.conftest import CHILD_SECONDS, SOURCE, source_python

PACKAGE = SOURCE / "src/evidence_manifest_toolkit"


def package_copy(directory: Path, changes: Mapping[str, bytes]) -> Path:
    """Copy the package and replace the named files.

    Parameters
    ----------
    directory : Path
        Owned directory for the copy.
    changes : Mapping
        Replacement bytes by name relative to the package. Each name must already exist.

    Returns
    -------
    Path
        The copy's source root, which holds ``src/evidence_manifest_toolkit``.
    """
    root = directory / "installation"
    copy = root / "src/evidence_manifest_toolkit"
    shutil.copytree(PACKAGE, copy, ignore=shutil.ignore_patterns("__pycache__"))
    for name, data in changes.items():
        assert (copy / name).is_file()
        (copy / name).write_bytes(data)
    return root


def run_copy(root: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    """Run Python arguments with the copied package first on the import path.

    Parameters
    ----------
    root : Path
        The copy's source root.
    *arguments : str
        Arguments of the interpreter.

    Returns
    -------
    subprocess.CompletedProcess
        The completed process.
    """
    return subprocess.run(
        source_python("-B", *arguments),
        cwd=root,
        env={
            **os.environ,
            "PYTHONPATH": os.pathsep.join((str(root / "src"), str(SOURCE))),
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
