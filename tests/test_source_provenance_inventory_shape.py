# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — a capability inventory that is not a JSON object

"""Refuse a capability inventory that is valid JSON but not an object.

The source-provenance guard reads ``capability-inventory.json`` to check that its recorded
source metadata names the current ``repository-domain.json``. An inventory that parses but is
an array, a string or a number cannot carry that metadata. In a copy of the real owned tree,
the guard then exits with status 4 and one ``configuration_invalid`` reason located at the
inventory, writes nothing to standard error, and reports nothing else.
"""

from pathlib import Path

import pytest

from tests.conftest import payload, run_guard


@pytest.mark.parametrize("document", ["[]\n", '"inventory"\n', "7\n"])
def test_a_capability_inventory_that_is_not_an_object_is_refused(root: Path, document: str) -> None:
    """A non-object inventory is an invalid configuration at its own location.

    Parameters
    ----------
    root : Path
        A copy of the real owned tree in its own Git work tree.
    document : str
        The inventory's replacement bytes: valid JSON that is not an object.
    """
    (root / "capability-inventory.json").write_text(document, encoding="utf-8")
    report = payload(run_guard("source_provenance", root), 4)
    assert report["reasons"] == [
        {
            "code": "configuration_invalid",
            "detail": "Required local infrastructure condition failed: configuration_invalid.",
            "location": "capability-inventory.json",
        }
    ]
