# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — frozen environment input identities

"""Bind complete Common environment inputs before any bootstrap mutation."""

from typing import Final

PYTHON_VERSION: Final = "3.13.18"
MAX_ARTIFACT_BYTES: Final = 20_000_000

SOURCE_PINS: Final = {
    "requirements-dev.in": "64267fee2dbc78d79debb35eb47f01fe9ac95b5bc35760e8800897a749b43ac4",
    "requirements-dev.txt": "15f6798f9aba4e6169f459a6ad285feab6a5c9444b36580aae951451d5a0c5c7",
    "requirements-runtime.txt": "53fb9f15806e98109c1aa3762fcda1ca266249e2c22fa145a6391f9e310aa6fd",
    "dependency-provenance.json": "4fa9e3f4b394b2b4b2e9bb2983db753007438a246645879ae8459931412f985b",
}
