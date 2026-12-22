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
    "requirements-dev.txt": "10b63ca06ead06fbc2ef18fdf529a9e01ad3d5ee2781b22b7d75e99f77a4d02a",
    "requirements-runtime.txt": "a38f0fae96d63e4d4d9b905c58f96d16e2ba054c8f71c665cc65cddcf8dd68ba",
    "dependency-provenance.json": "23bc2b42bc91972463d1a25df3b806f07c79d0bec4fb2dd72da1013628591c87",
}
