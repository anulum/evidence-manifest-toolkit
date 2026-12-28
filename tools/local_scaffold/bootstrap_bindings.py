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
    "requirements-dev.txt": "1b41c51087ddad23fc1c6d0b2630b81c8807a8ba9a30a9ba6caa700faaadbf2e",
    "requirements-runtime.txt": "d75b3b5f4769ddd6a94a1a61e1435cde8f1820d16c91a09f17fe966e370e8948",
    "dependency-provenance.json": "acd8d9eaa03012fbdd6f5bc8617c5d013bbc55725041068aa0e2ec0841fc9c69",
}
