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
MAX_ARTEFACT_BYTES: Final = 20_000_000

SOURCE_PINS: Final = {
    "requirements-dev.in": "413ad1fd857026474b28a7b2ce80428a0ea35b8ce99458f2d04e268ddc6088b3",
    "requirements-dev.txt": "1fafc2d652308ec129631932e2b3f2a7dc5140c3a568583a8580e49205c2a1c3",
    "requirements-runtime.txt": "d75b3b5f4769ddd6a94a1a61e1435cde8f1820d16c91a09f17fe966e370e8948",
    "dependency-provenance.json": "26727054cf683ce127b025d40ee8f46e7d04375e30931fb6f57a52770717f1a9",
}
