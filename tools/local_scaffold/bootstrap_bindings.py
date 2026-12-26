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
    "requirements-dev.txt": "8f2c3566b0a7092884dccd5f36b7ff8af270fd4e2b08ff451ec51f4bae749642",
    "requirements-runtime.txt": "f748306d8d9f0e4ca3eb90227b26ad021f2d2fe089d050f994519707592e41d2",
    "dependency-provenance.json": "aa3352a291dd6a815fbdcb985b8acecc49492484ae90a5ff5dd80b917c045f3e",
}
