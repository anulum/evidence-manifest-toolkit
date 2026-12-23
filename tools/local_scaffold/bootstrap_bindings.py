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
    "requirements-dev.in": "0ac2229a2f4a3d1276826493199007c75ec2e84c55b0b26e5f8eb3cfd0bf1b22",
    "requirements-dev.txt": "bec3577e1f9c665b34424d03c5c294e9a16216a4a4faed2cddb6fc9b983ce858",
    "requirements-runtime.txt": "53fb9f15806e98109c1aa3762fcda1ca266249e2c22fa145a6391f9e310aa6fd",
    "dependency-provenance.json": "8bf21bfa73291f0b58ed76fc8ff049672c44a10bab06774a313854584c4ef451",
}
