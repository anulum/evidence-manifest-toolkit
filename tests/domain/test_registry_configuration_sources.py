# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — caller schema registry argument of the public operations

"""Refuse every malformed caller schema registry, and admit the valid extensions it allows.

Each case changes the original current verification fixture's registry in one way and
calls the public unsigned ``seal`` of the original manifest. A malformed registry is a
configuration error at the changed entry's pointer; a valid extension seals unchanged.
The module also states acquire_control_link's postcondition, which the signing
authority's typed guard relies on.
"""

import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any, cast

import pytest
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    BlobRef,
    ConfigurationError,
    ReferenceUnavailable,
    RegistryEntry,
    SchemaDependency,
    SchemaRegistry,
    seal,
)
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._typed_control import acquire_control_link

_STATEMENT = "evidence_manifest_toolkit.signed_statement.v1"
_CUSTOM = "fixture_tool.custom_record.v1"
_DIALECT = "https://json-schema.org/draft/2020-12/schema"


def _schema_ref(data: bytes) -> BlobRef:
    """Return the raw-bytes schema reference of whole schema bytes.

    Parameters
    ----------
    data : bytes
        Entire schema bytes.

    Returns
    -------
    BlobRef
        Their reference.
    """
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    return BlobRef(digest, str(len(data)), "application/schema+json", "raw_bytes", None)


def _schema(identifier: str, **members: object) -> bytes:
    """Return the bytes of a small Draft 2020-12 schema.

    Parameters
    ----------
    identifier : str
        Its ``$id``.
    **members : object
        Further root members.

    Returns
    -------
    bytes
        Its canonical bytes.
    """
    value = {"$schema": _DIALECT, "$id": identifier, "type": "object", **members}
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _entry(registry: SchemaRegistry, schema_id: str) -> RegistryEntry:
    """Return one original registry entry.

    Parameters
    ----------
    registry : SchemaRegistry
        Original registry.
    schema_id : str
        The entry's schema.

    Returns
    -------
    RegistryEntry
        The entry.
    """
    return next(entry for entry in registry.entries if entry.schema_id == schema_id)


def _replace(registry: SchemaRegistry, schema_id: str, **changes: Any) -> SchemaRegistry:
    """Return the registry with one entry's fields changed.

    Parameters
    ----------
    registry : SchemaRegistry
        Original registry.
    schema_id : str
        The entry to change.
    **changes : Any
        Its changed fields.

    Returns
    -------
    SchemaRegistry
        The changed registry.
    """
    return dataclasses.replace(
        registry,
        entries=tuple(
            dataclasses.replace(entry, **changes) if entry.schema_id == schema_id else entry
            for entry in registry.entries
        ),
    )


def _custom(registry: SchemaRegistry, **changes: Any) -> RegistryEntry:
    """Return a valid caller-owned entry outside the toolkit's declared schemas.

    Parameters
    ----------
    registry : SchemaRegistry
        Original registry, whose statement entry supplies the remaining fields.
    **changes : Any
        Changed fields.

    Returns
    -------
    RegistryEntry
        The entry.
    """
    data = _schema("urn:fixture-tool:custom-record")
    entry = dataclasses.replace(
        _entry(registry, _STATEMENT),
        schema_id=_CUSTOM,
        owner="FIXTURE-TOOL",
        schema_role="common_evidence",
        schema_bytes=data,
        schema_ref=_schema_ref(data),
        common_semantics_id="evidence_manifest_toolkit.common_json.v1",
        reference_paths=(),
        schema_dependencies=(),
    )
    return dataclasses.replace(entry, **changes)


def _extended(registry: SchemaRegistry, entry: RegistryEntry) -> SchemaRegistry:
    """Return the registry with one more entry.

    Parameters
    ----------
    registry : SchemaRegistry
        Original registry.
    entry : RegistryEntry
        The added entry.

    Returns
    -------
    SchemaRegistry
        The extended registry.
    """
    return dataclasses.replace(registry, entries=(*registry.entries, entry))


def _seal(fixture: _Fixture, registry: object, population: dict[str, Path] | None = None) -> None:
    """Seal the original manifest, unsigned, under a possibly malformed registry.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    registry : object
        Caller registry.
    population : dict or None
        Resolver population; the original one when None.
    """
    result = seal(
        fixture.content,
        schema_id=_MANIFEST,
        registry=cast(Any, registry),
        resolver=_FileResolver(fixture.population if population is None else population),
        limits=fixture.limits,
    )
    assert result.canonical_content == fixture.content


def _registry_case(fixture: _Fixture, case: str) -> SchemaRegistry:
    """Return the fixture registry changed for one malformed-registry case.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The change.

    Returns
    -------
    SchemaRegistry
        The changed registry.
    """
    registry = fixture.registry
    manifest = _entry(registry, _MANIFEST)
    paths = manifest.reference_paths
    schema = json.loads(manifest.schema_bytes)
    stricter = json.dumps(
        {**schema, "required": [*schema.get("required", []), "fixture_extra_field"]},
        sort_keys=True,
    ).encode("ascii")
    cases: dict[str, object] = {
        "snapshot-digest-malformed": lambda: dataclasses.replace(
            registry, snapshot_ref=dataclasses.replace(registry.snapshot_ref, digest="sha256:zz")
        ),
        "no-entries": lambda: dataclasses.replace(registry, entries=()),
        "paths-not-a-tuple": lambda: _replace(registry, _MANIFEST, reference_paths=list(paths)),
        "repeated-schema": lambda: dataclasses.replace(
            registry, entries=(*registry.entries, manifest)
        ),
        "schema-reference-mismatch": lambda: _replace(
            registry,
            _MANIFEST,
            schema_ref=dataclasses.replace(manifest.schema_ref, digest="sha256:" + "0" * 64),
        ),
        "declared-owner-changed": lambda: _replace(registry, _MANIFEST, owner="ANOTHER-TOOL"),
        "declared-semantics-changed": lambda: _replace(
            registry, _MANIFEST, common_semantics_id="evidence_manifest_toolkit.common_json.v1"
        ),
        "declared-constraints-changed": lambda: _replace(
            registry, _MANIFEST, schema_bytes=stricter, schema_ref=_schema_ref(stricter)
        ),
        "declared-schema-boolean": lambda: _replace(
            registry, _MANIFEST, schema_bytes=b"true", schema_ref=_schema_ref(b"true")
        ),
        "declared-path-dropped": lambda: _replace(registry, _MANIFEST, reference_paths=paths[1:]),
        "declared-path-optional": lambda: _replace(
            registry,
            _MANIFEST,
            reference_paths=(
                dataclasses.replace(paths[0], requirement="policy_optional"),
                *paths[1:],
            ),
        ),
        "path-identifier-repeated": lambda: _replace(
            registry,
            _MANIFEST,
            reference_paths=(
                *paths,
                dataclasses.replace(paths[0], steps=({"kind": "member", "name": "other_ref"},)),
            ),
        ),
        "custom-semantics-reserved": lambda: _extended(
            registry,
            _custom(
                registry, common_semantics_id="evidence_manifest_toolkit.signed_statement_common.v1"
            ),
        ),
        "custom-claims-without-inventory-semantics": lambda: _extended(
            registry,
            _custom(
                registry,
                schema_bytes=_schema(
                    "urn:fixture-tool:claims", properties={"claims": {"type": "array"}}
                ),
                schema_ref=_schema_ref(
                    _schema("urn:fixture-tool:claims", properties={"claims": {"type": "array"}})
                ),
            ),
        ),
        "dependency-media-type": lambda: _extended(
            registry,
            _custom(
                registry,
                schema_dependencies=(
                    SchemaDependency(
                        "urn:fixture-tool:dependency",
                        dataclasses.replace(manifest.schema_ref, media_type="application/json"),
                    ),
                ),
            ),
        ),
        "dependency-cached-length-mismatch": lambda: _extended(
            registry,
            _custom(
                registry,
                schema_dependencies=(
                    SchemaDependency(
                        "urn:fixture-tool:dependency",
                        dataclasses.replace(manifest.schema_ref, byte_length="1"),
                    ),
                ),
            ),
        ),
        "dependency-media-not-unicode": lambda: _extended(
            registry,
            _custom(
                registry,
                schema_dependencies=(
                    SchemaDependency(
                        "urn:fixture-tool:dependency",
                        dataclasses.replace(manifest.schema_ref, media_type="\ud800"),
                    ),
                ),
            ),
        ),
        "dependency-digest-line-feed": lambda: _extended(
            registry,
            _custom(
                registry,
                schema_dependencies=(
                    SchemaDependency(
                        "urn:fixture-tool:dependency",
                        dataclasses.replace(
                            manifest.schema_ref, digest=manifest.schema_ref.digest + "\n"
                        ),
                    ),
                ),
            ),
        ),
        "dependency-uri-not-the-schema-id": lambda: _extended(
            registry,
            _custom(
                registry,
                schema_dependencies=(
                    SchemaDependency("urn:fixture-tool:dependency", manifest.schema_ref),
                ),
            ),
        ),
    }
    builder = cases[case]
    assert callable(builder)
    return cast(SchemaRegistry, builder())


@pytest.mark.parametrize(
    ("case", "pointer"),
    (
        ("snapshot-digest-malformed", "/registry/snapshot_ref"),
        ("no-entries", "/registry/entries"),
        ("paths-not-a-tuple", "/registry/entries/2"),
        ("repeated-schema", "/registry/entries/8/schema_id"),
        ("schema-reference-mismatch", "/registry/entries/2/schema_ref"),
        ("declared-owner-changed", "/registry/entries/2/owner"),
        ("declared-semantics-changed", "/registry/entries/2/common_semantics_id"),
        ("declared-constraints-changed", "/registry/entries/2/schema_bytes"),
        ("declared-schema-boolean", "/registry/entries/2/schema_bytes"),
        ("declared-path-dropped", "/registry/entries/2/reference_paths"),
        ("declared-path-optional", "/registry/entries/2/reference_paths"),
        ("path-identifier-repeated", "/registry/entries/2/reference_paths/11/path_id"),
        ("custom-semantics-reserved", "/registry/entries/8/common_semantics_id"),
        ("custom-claims-without-inventory-semantics", "/registry/entries/8/common_semantics_id"),
        ("dependency-media-type", "/registry/entries/8/schema_dependencies/0/schema_ref"),
        (
            "dependency-cached-length-mismatch",
            "/registry/entries/8/schema_dependencies/0/schema_ref",
        ),
        ("dependency-digest-line-feed", "/registry/entries/8"),
        # The entry schema admits every text as a media type; the reference decoder does not.
        ("dependency-media-not-unicode", "/registry/entries/8/schema_dependencies/0/schema_ref"),
        ("dependency-uri-not-the-schema-id", "/registry/entries/8/schema_dependencies/0"),
    ),
)
def test_malformed_registry_is_a_configuration_error(
    fixture: _Fixture, case: str, pointer: str
) -> None:
    """Each malformed registry is refused at the changed entry's pointer.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The change.
    pointer : str
        Expected configuration pointer.
    """
    with pytest.raises(ConfigurationError) as refused:
        _seal(fixture, _registry_case(fixture, case))
    assert refused.value.reason.pointer == pointer


def test_valid_registry_extensions_seal_unchanged(fixture: _Fixture) -> None:
    """Valid caller entries, an index form of a declared path and a named dependency are admitted.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    registry = fixture.registry
    _seal(fixture, _extended(registry, _custom(registry)))
    paths = _entry(registry, _MANIFEST).reference_paths
    each = next(path for path in paths if any(step.get("kind") == "each" for step in path.steps))
    first = dataclasses.replace(
        each,
        path_id=each.path_id + "-first",
        steps=tuple(
            {"kind": "index", "index": "0"} if step.get("kind") == "each" else step
            for step in each.steps
        ),
    )
    _seal(fixture, _replace(registry, _MANIFEST, reference_paths=(*paths, first)))
    claims = _schema("urn:fixture-tool:claims", properties={"claims": {"type": "array"}})
    _seal(
        fixture,
        _extended(
            registry,
            _custom(
                registry,
                schema_bytes=claims,
                schema_ref=_schema_ref(claims),
                common_semantics_id="evidence_manifest_toolkit.claim_inventory_common.v1",
            ),
        ),
    )
    _seal(
        fixture,
        _extended(
            registry, _custom(registry, schema_bytes=b"true", schema_ref=_schema_ref(b"true"))
        ),
    )
    manifest = _entry(registry, _MANIFEST)
    named = SchemaDependency(json.loads(manifest.schema_bytes)["$id"], manifest.schema_ref)
    _seal(fixture, _extended(registry, _custom(registry, schema_dependencies=(named,))))


@pytest.mark.parametrize("bytes_case", ("absent", "different", "exact"))
def test_an_external_schema_dependency_is_read_and_checked(
    fixture: _Fixture, tmp_path: Path, bytes_case: str
) -> None:
    """A dependency not in the registry is read through the resolver and identity-checked.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Owned directory for the dependency's bytes.
    bytes_case : str
        Whether the resolver lacks the bytes, returns other bytes or returns them exactly.
    """
    external = _schema("urn:fixture-tool:external", type="string")
    reference = _schema_ref(external)
    registry = _extended(
        fixture.registry,
        _custom(
            fixture.registry,
            schema_dependencies=(SchemaDependency("urn:fixture-tool:external", reference),),
        ),
    )
    population = dict(fixture.population)
    if bytes_case != "absent":
        path = tmp_path / "dependency.json"
        path.write_bytes(external if bytes_case == "exact" else external + b" ")
        population[reference.digest + "|raw_bytes"] = path
    if bytes_case == "absent":
        with pytest.raises(ReferenceUnavailable):
            _seal(fixture, registry, population)
        return
    if bytes_case == "exact":
        _seal(fixture, registry, population)
        return
    with pytest.raises(ConfigurationError) as refused:
        _seal(fixture, registry, population)
    assert refused.value.reason.pointer == "/registry/entries/8/schema_dependencies/0/schema_ref"


def test_acquire_control_link_returns_both_parts_exactly_when_nothing_is_missing_or_refused(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """The link holds a reference and a document unless a digest is missing or a reason refuses.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Owned directory for a schema-invalid certificate.

    Notes
    -----
    The signing authority's typed guard for a reference or document of None relies on
    this postcondition of the control-link acquisition.
    """
    from tests.domain.test_signed_sealing_sources import _statement

    certificate = _statement(fixture.control("group_certificate"))["content_digest"]
    invalid = tmp_path / "invalid-certificate.json"
    invalid.write_bytes(b'{"schema_id":"evidence_manifest_toolkit.group_certificate.v1"}')
    invalid_digest = "sha256:" + hashlib.sha256(invalid.read_bytes()).hexdigest()
    population = {**fixture.population, invalid_digest + "|jcs_content": invalid}
    outcomes = []
    for digest in (certificate, "sha256:" + "0" * 64, invalid_digest):
        link = acquire_control_link(
            digest,
            field="group_certificate_digest",
            statement_digest="sha256:" + "1" * 64,
            resolver=_FileResolver(population),
            budget=ReferenceBudget(fixture.limits),
        )
        whole = link.reference is not None and link.document is not None
        assert whole == (link.missing_digest is None and not link.observation.reasons)
        outcomes.append((whole, link.missing_digest is not None, bool(link.observation.reasons)))
    assert outcomes == [(True, False, False), (False, True, True), (False, False, True)]
