# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the public offline submodule's pinned surface

"""Pin the offline submodule's names, their identity with the private objects and the root's silence."""

import evidence_manifest_toolkit as toolkit
from evidence_manifest_toolkit import offline
from evidence_manifest_toolkit._configuration_wire import (
    decode_limits,
    decode_policy,
    decode_registry,
    decode_trust,
)
from evidence_manifest_toolkit._json import AcquiredDocument, acquire_document
from evidence_manifest_toolkit._offline_store import OfflineStore


def test_the_submodule_exports_exactly_the_store_decoders_and_acquisition() -> None:
    """Its seven names are the store, the four decoders and document acquisition with its result."""
    assert tuple(offline.__all__) == (
        "AcquiredDocument",
        "OfflineStore",
        "acquire_document",
        "decode_limits",
        "decode_policy",
        "decode_registry",
        "decode_trust",
    )
    public = {name for name in vars(offline) if not name.startswith("_")}
    assert public == set(offline.__all__)


def test_each_name_is_the_identical_private_object() -> None:
    """The facade re-exports; it defines nothing of its own, so no behaviour can diverge."""
    assert offline.OfflineStore is OfflineStore
    assert offline.AcquiredDocument is AcquiredDocument
    assert offline.acquire_document is acquire_document
    assert offline.decode_limits is decode_limits
    assert offline.decode_policy is decode_policy
    assert offline.decode_registry is decode_registry
    assert offline.decode_trust is decode_trust


def test_the_package_root_does_not_export_the_offline_names() -> None:
    """The root keeps its pinned surface; the offline names stay in their submodule."""
    for name in offline.__all__:
        assert name not in toolkit.__all__
