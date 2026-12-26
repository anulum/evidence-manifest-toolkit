# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance

"""Hold the lane for newer interpreters to the development lock and to its own files."""

import re
import subprocess

import pytest

from tests.conftest import CHILD_SECONDS, SOURCE

PIN = re.compile(
    r"^([A-Za-z0-9][\w.-]*)==(\S+) \\\n((?:    --hash=sha256:[0-9a-f]{64}.*\n)+)", re.M
)


def pins(name: str) -> dict[str, tuple[str, int]]:
    """Return the version and the number of files of every package of a lock."""
    text = (SOURCE / name).read_text(encoding="utf-8")
    found = {
        match[1].lower(): (match[2], match[3].count("--hash=")) for match in PIN.finditer(text)
    }
    assert len(found) == len(re.findall(r"^[A-Za-z0-9][\w.-]*==", text, re.M))
    return found


def test_the_interpreter_lock_repeats_the_versions_of_the_development_lock() -> None:
    """Every package of the lane has the version that the audited development lock selects."""
    lane, development = pins("requirements-interpreters.txt"), pins("requirements-dev.txt")
    assert {"pytest", "pytest-xdist", "poetry-core"} < set(lane)
    assert set(pins("requirements-runtime.txt")) < set(lane)
    assert {name: version for name, (version, _) in lane.items()} == {
        name: development[name][0] for name in lane
    }


def test_a_compiled_package_offers_files_for_more_than_one_interpreter() -> None:
    """The development lock selects one file for each package; the lane needs those of all versions."""
    lane, development = pins("requirements-interpreters.txt"), pins("requirements-dev.txt")
    for name in ("coverage", "pyyaml", "rpds-py"):
        assert development[name][1] == 1
        assert lane[name][1] > 1


@pytest.mark.parametrize("target", ["interpreter-environment", "interpreter-tests"])
def test_the_lane_never_uses_an_interpreter_that_nobody_named(target: str) -> None:
    """Without a named interpreter the target ends before it creates or runs anything."""
    result = subprocess.run(
        ["make", "--no-print-directory", target, "INTERPRETER="],
        cwd=SOURCE,
        capture_output=True,
        check=False,
        timeout=CHILD_SECONDS,
    )
    assert result.returncode == 2
    assert result.stdout == b'test -n ""\n'
