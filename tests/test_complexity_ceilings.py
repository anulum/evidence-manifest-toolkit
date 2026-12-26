# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance

"""Hold the complexity ceilings of the lint to the values that the source reaches."""

import subprocess
import sys
import tomllib
from typing import Any

import pytest

from tests.conftest import CHILD_SECONDS, SOURCE


def lint_settings(configuration: str) -> dict[str, Any]:
    """Return the lint table of the project's or of a folder's own Ruff configuration."""
    settings: dict[str, Any] = tomllib.loads((SOURCE / configuration).read_text(encoding="utf-8"))
    ruff: dict[str, Any] = settings["tool"]["ruff"] if "tool" in settings else settings
    lint: dict[str, Any] = ruff["lint"]
    return lint


@pytest.mark.parametrize(
    ("configuration", "folders"),
    [("pyproject.toml", ("src", "tools")), ("tests/ruff.toml", ("tests",))],
)
def test_a_complexity_ceiling_is_the_value_that_its_folders_reach(
    configuration: str, folders: tuple[str, ...]
) -> None:
    """A ceiling admits every function of its folders, and one less refuses the most complex."""
    ceiling = lint_settings(configuration)["mccabe"]["max-complexity"]
    exits = [
        subprocess.run(
            [
                *(sys.executable, "-I", "-m", "ruff", "check", "--no-cache"),
                *("--no-respect-gitignore", "--select", "C901"),
                *("--config", f"lint.mccabe.max-complexity={limit}"),
                *folders,
            ],
            cwd=SOURCE,
            capture_output=True,
            check=False,
            timeout=CHILD_SECONDS,
        ).returncode
        for limit in (ceiling, ceiling - 1)
    ]
    assert exits == [0, 1]


def test_the_lint_measures_the_complexity() -> None:
    """The project's lint selects the complexity rule, and the tests add only their own ceiling."""
    assert "C90" in lint_settings("pyproject.toml")["select"]
    own = lint_settings("tests/ruff.toml")
    assert list(own) == ["mccabe"]
    assert list(own["mccabe"]) == ["max-complexity"]
