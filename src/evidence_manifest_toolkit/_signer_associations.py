# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — signer associations supplied by a trusted installation

"""Hold the signers that this installation associates with a caller's adapter reference.

The published package associates none, so every signed command refuses before it signs. A
trusted installation that owns a qualified signer supplies its association in this module. No
configuration, environment variable or plugin group fills it.

This module is one of the implementation's identified source bodies. An installation that
changes it is another implementation: verification of a raw launch there needs a method whose
implementation descriptor names the changed module's length and digest.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from ._interfaces import Signer
from ._trust_types import SignerConfig


@dataclass(frozen=True, slots=True)
class Association:
    """Hold only an independently selected descriptor and an actual existing Signer.

    Attributes
    ----------
    descriptor : SignerConfig
        Exact original four-field identity independently selected by the trusted installation.
    signer : Signer
        Actual already qualified owner-controlled object; this value performs no enrollment,
        device discovery, code import, factory call or qualification transaction.
    """

    descriptor: SignerConfig
    signer: Signer


INSTALLATION: Mapping[str, Association] = MappingProxyType({})
