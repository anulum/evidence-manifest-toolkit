# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the public offline submodule: local store, configuration decoders, document acquisition

"""Give a consumer the Toolkit's own offline store, configuration decoders and document acquisition.

These are the objects the Toolkit itself uses, exported unchanged so that a consumer never
imports a private module and never re-implements a contract the Toolkit defines:

- ``OfflineStore`` is the Toolkit's ``Resolver`` over one caller-selected flat directory of
  files named by their digest; it refuses symlinks and special files.
- ``decode_registry``, ``decode_policy`` and ``decode_trust`` read the schema registry, the
  verification policy and the caller trust from their parsed JSON wire form, and
  ``decode_limits`` reads the six operation bounds from an acquired configuration document.
- ``acquire_document`` acquires bounded strict JSON and keeps its original numeric tokens, and
  ``AcquiredDocument`` is its result.

They are not among the package's seven pure operations, and the package root does not export them.
"""

from ._configuration_wire import decode_limits, decode_policy, decode_registry, decode_trust
from ._json import AcquiredDocument, acquire_document
from ._offline_store import OfflineStore

__all__ = [
    "AcquiredDocument",
    "OfflineStore",
    "acquire_document",
    "decode_limits",
    "decode_policy",
    "decode_registry",
    "decode_trust",
]
