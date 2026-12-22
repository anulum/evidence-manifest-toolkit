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
    "requirements-dev.txt": "d62a67a83a1c149b9d205d1a947fa9018d7d331f0af24c45b5bcfd9e8e6cd5dd",
    "requirements-runtime.txt": "53fb9f15806e98109c1aa3762fcda1ca266249e2c22fa145a6391f9e310aa6fd",
    "dependency-provenance.json": "57305579703459970b6ec2ef91d33d136d155fe4c15385afb59e2912d5b556ee",
}
