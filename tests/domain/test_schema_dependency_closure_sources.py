# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — contradictions in the schema dependency closure

"""Refuse a schema dependency closure that pins one resource twice or reaches an ambiguous one.

Each case extends the original registry by caller entries and seals an empty record under
the last one through the public ``seal``. An entry declaring the same resource URI under two
different schema pins is refused at its dependencies, and so is an entry whose dependency is
a schema that two registry entries carry with different dependency declarations.
"""

import json

import pytest
from tests.domain.test_registry_configuration_sources import (
    _custom,
    _entry,
    _extended,
    _schema,
    _schema_ref,
)
from tests.domain.test_signed_sealing_sources import _CERTIFICATE, _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import ConfigurationError, SchemaDependency, SchemaRegistry, seal


def _refusal(fixture: _Fixture, registry: SchemaRegistry, schema_id: str) -> str | None:
    """Seal an empty record under one caller entry and return the refusal's pointer.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    registry : SchemaRegistry
        The extended registry.
    schema_id : str
        The caller entry's schema identifier.

    Returns
    -------
    str or None
        The configuration refusal's pointer.
    """
    with pytest.raises(ConfigurationError) as refused:
        seal(
            b"{}",
            schema_id=schema_id,
            registry=registry,
            resolver=_FileResolver(fixture.population),
            limits=fixture.limits,
        )
    return refused.value.reason.pointer


def test_one_resource_pinned_twice_is_refused(fixture: _Fixture) -> None:
    """An entry declaring the manifest schema's URI under two different pins is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    manifest = _entry(fixture.registry, _MANIFEST)
    certificate = _entry(fixture.registry, _CERTIFICATE)
    uri = json.loads(manifest.schema_bytes)["$id"]
    data = _schema("urn:fixture-tool:custom-record")
    entry = _custom(
        fixture.registry,
        schema_bytes=data,
        schema_ref=_schema_ref(data),
        schema_dependencies=(
            SchemaDependency(uri, manifest.schema_ref),
            SchemaDependency(uri, certificate.schema_ref),
        ),
    )
    index = len(fixture.registry.entries)
    assert _refusal(fixture, _extended(fixture.registry, entry), entry.schema_id) == (
        f"/registry/entries/{index}/schema_dependencies"
    )


def test_a_dependency_carried_with_two_declarations_is_refused(fixture: _Fixture) -> None:
    """A dependency schema two entries carry with different declarations is ambiguous.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    manifest = _entry(fixture.registry, _MANIFEST)
    shared = _schema("urn:fixture-tool:shared")
    plain = _custom(
        fixture.registry,
        schema_id="fixture_tool.shared_plain.v1",
        schema_bytes=shared,
        schema_ref=_schema_ref(shared),
    )
    declaring = _custom(
        fixture.registry,
        schema_id="fixture_tool.shared_declaring.v1",
        schema_bytes=shared,
        schema_ref=_schema_ref(shared),
        schema_dependencies=(
            SchemaDependency(json.loads(manifest.schema_bytes)["$id"], manifest.schema_ref),
        ),
    )
    data = _schema("urn:fixture-tool:custom-record")
    dependent = _custom(
        fixture.registry,
        schema_bytes=data,
        schema_ref=_schema_ref(data),
        schema_dependencies=(SchemaDependency("urn:fixture-tool:shared", _schema_ref(shared)),),
    )
    registry = fixture.registry
    for entry in (plain, declaring, dependent):
        registry = _extended(registry, entry)
    index = len(fixture.registry.entries) + 2
    assert _refusal(fixture, registry, dependent.schema_id) == (
        f"/registry/entries/{index}/schema_dependencies"
    )
