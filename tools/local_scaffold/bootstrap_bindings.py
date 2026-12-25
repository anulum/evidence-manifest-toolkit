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
    "requirements-dev.in": "03a993d1e49318a5ead3825915d04fe06c38c923c80a5ffd7abc301ae71e7c74",
    "requirements-dev.txt": "06471702659e511ac02035bda11b53536724cee5cb0ebd5d966e9e07bb7ed249",
    "requirements-runtime.txt": "f748306d8d9f0e4ca3eb90227b26ad021f2d2fe089d050f994519707592e41d2",
    "dependency-provenance.json": "bb88ef3762120e6d2a61baaf90330af195bdfdc0657e509881d7cd49c339af55",
}
