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
nowhere, prints nothing and exposes the command's own ``main``, named by its module.
"""

import importlib

import pytest


def test_importing_the_entry_point_runs_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    """Importing ``evidence_manifest_toolkit.__main__`` runs no command and prints nothing.

    Parameters
    ----------
    capsys : pytest.CaptureFixture
        Captured standard streams.
    """
    module = importlib.import_module("evidence_manifest_toolkit.__main__")
    assert callable(module.main)
    assert module.main.__module__ == "evidence_manifest_toolkit._cli"
    assert capsys.readouterr() == ("", "")
