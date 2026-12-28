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
    "requirements-dev.in": "384353a77f15457da43aebce23098fc74547c17236aa4c186bf320e5efa60b3b",
    "requirements-dev.txt": "75c22a2e0c2fefa3fbef8fb87fa24c22d6e45276a4c4ebef1a097a48216c53b2",
    "requirements-runtime.txt": "d75b3b5f4769ddd6a94a1a61e1435cde8f1820d16c91a09f17fe966e370e8948",
    "dependency-provenance.json": "31a0eb43f621a054999b2a5796f7280fa03e8a8b23961a89d28c696456634bdb",
}
