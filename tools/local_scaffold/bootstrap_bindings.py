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
    "requirements-dev.in": "4bce3375904501e0d06cae7d511b7c49ce4c27fe3201a16786f841d1f1d3214f",
    "requirements-dev.txt": "b390061cf8b4f6260f4d912aa7075acd2568c32ab010d620866f6e09e5ae8e44",
    "requirements-runtime.txt": "d75b3b5f4769ddd6a94a1a61e1435cde8f1820d16c91a09f17fe966e370e8948",
    "dependency-provenance.json": "66774dc48d6a643f5206be07307856571165950607f35a476647ee8fed6bf43f",
}
