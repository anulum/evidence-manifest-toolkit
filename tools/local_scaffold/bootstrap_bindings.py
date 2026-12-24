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
    "requirements-dev.txt": "4dc662bfd15ff55b7cfeda6b866de330f2bdbc8121d5523c72c2a0c6faacebb9",
    "requirements-runtime.txt": "53fb9f15806e98109c1aa3762fcda1ca266249e2c22fa145a6391f9e310aa6fd",
    "dependency-provenance.json": "5ac0ca535f6732089f8d48d6349615b91706e6801aabe1e05447c3715f1e71ef",
}
