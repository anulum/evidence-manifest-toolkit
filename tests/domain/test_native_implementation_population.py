# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the native implementation descriptor names the whole package population

"""Hold the native implementation descriptor to the package's actual Python and JSON files.

An installed self-bound verification matches the installed package against this descriptor and
refuses any difference, so a module added without updating the descriptor breaks every installed
launch. This check reads the source package directly and needs no native environment.
"""

import hashlib
import json
from pathlib import Path

import evidence_manifest_toolkit

PACKAGE = Path(str(evidence_manifest_toolkit.__file__)).parent
DESCRIPTOR = "_native_launch_implementation.json"


def _population() -> list[dict[str, str]]:
    """Return each package Python or JSON file other than the descriptor, as its descriptor row.

    Returns
    -------
    list[dict[str, str]]
        Rows of relative file name, byte length and SHA-256, sorted by file name.
    """
    rows = []
    for path in sorted(PACKAGE.rglob("*")):
        relative = path.relative_to(PACKAGE).as_posix()
        if not path.is_file() or path.suffix not in {".py", ".json"} or relative == DESCRIPTOR:
            continue
        if "__pycache__" in path.parts:
            continue
        data = path.read_bytes()
        rows.append(
            {
                "filename": relative,
                "byte_length": str(len(data)),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return sorted(rows, key=lambda row: row["filename"])


def test_the_descriptor_lists_exactly_the_package_population() -> None:
    """Every package Python and JSON file is listed with its length and digest, and nothing else."""
    descriptor = json.loads((PACKAGE / DESCRIPTOR).read_bytes())
    assert descriptor["implementation_files"] == _population()


def test_the_descriptor_rows_are_sorted_and_unique() -> None:
    """The rows are in file-name order with one row per file."""
    names = [
        row["filename"]
        for row in json.loads((PACKAGE / DESCRIPTOR).read_bytes())["implementation_files"]
    ]
    assert names == sorted(set(names))
