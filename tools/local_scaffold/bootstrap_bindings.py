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
    "requirements-dev.txt": "7cc8090eed68549d8340bcebeb88078219c66e0caad9dfddc5bf3f0b212ea205",
    "requirements-runtime.txt": "53fb9f15806e98109c1aa3762fcda1ca266249e2c22fa145a6391f9e310aa6fd",
    "dependency-provenance.json": "989ab195b9d7cdf971073dcd1bac09472da6892ec2f5d89a5e8e7564ca932565",
}
