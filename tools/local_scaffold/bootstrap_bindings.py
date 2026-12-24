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
    "requirements-dev.in": "16b904eff10d5c4a288c17678f9199045c355e64a88f70f104286d1d3bbae15a",
    "requirements-dev.txt": "fc4de882b2e99af42b89719c274cae24388fb595f813bf74b958c6739ca09449",
    "requirements-runtime.txt": "f748306d8d9f0e4ca3eb90227b26ad021f2d2fe089d050f994519707592e41d2",
    "dependency-provenance.json": "32f6d25600658dd34feec9d3cd80d8f54c75095d9a9a12636b29e31d699663aa",
}
