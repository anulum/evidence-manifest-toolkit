# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — contracts of the reference selectors and static schemas

"""Refuse a malformed selector, schema or resource at each operation that receives one.

A registry that reaches these operations through ``seal`` has already passed the packaged
entry schema. Each operation still checks the part of its input that it uses, so a caller
that hands it a selector, a schema or an already used budget directly gets the same refusal.
"""

from dataclasses import asdict, replace
from typing import Any, cast

import pytest
from tests.domain.test_registry_configuration_sources import (
    _custom,
    _entry,
    _extended,
    _schema,
    _schema_ref,
)
from tests.domain.test_signed_sealing_sources import _CERTIFICATE, _MANIFEST, _SNAPSHOT, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import ConfigurationError, SchemaDependency
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._closure import ClosureRoot, traverse_closure
from evidence_manifest_toolkit._control_context import control_target_schema
from evidence_manifest_toolkit._json import acquire_document
from evidence_manifest_toolkit._reference_paths import validate_path
from evidence_manifest_toolkit._registry import common_schema, validate_registry
from evidence_manifest_toolkit._registry_types import ReferencePath
from evidence_manifest_toolkit._schema_paths import validate_schema_path
from evidence_manifest_toolkit._schema_resources import (
    StaticSchema,
    bind_resources,
    parse_schema,
    subschemas,
)
from evidence_manifest_toolkit._subject_formats import (
    select_subject_format,
    subject_format_reasons,
)
from evidence_manifest_toolkit._successor_formats import load_fixed_format
from evidence_manifest_toolkit._typed_control import acquire_control_link

_POINTER = "/selected"
_PATH = ReferencePath(
    "caller-reference", ({"kind": "member", "name": "value"},), "refuse", "refuse", "when_present"
)
_REFERENCE_SHAPE = {
    "type": "object",
    "properties": {
        name: {"type": "string"} for name in ("digest", "byte_length", "media_type", "digest_basis")
    },
}
_PRIVATE = "autonomous-evaluation-clock-witness-source-r4"
_NATIVE = "evidence_manifest_toolkit.signed_statement.v2"


def _static(fixture: _Fixture, **members: object) -> StaticSchema:
    """Bind a small caller schema with the given members and no dependency.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    **members : object
        Root members of the schema.

    Returns
    -------
    StaticSchema
        The bound schema.
    """
    data = _schema("urn:fixture-tool:selected", **members)
    return bind_resources(
        _custom(fixture.registry, schema_bytes=data, schema_ref=_schema_ref(data)),
        parse_schema(data, limits=fixture.limits, pointer=_POINTER),
        sources={},
        pointer=_POINTER,
    )


@pytest.mark.parametrize(
    ("changed", "pointer"),
    (
        (replace(_PATH, absent=cast(Any, "ignore")), "/absent"),
        (replace(_PATH, null=cast(Any, "ignore")), "/null"),
        (replace(_PATH, requirement=cast(Any, "optional")), "/requirement"),
        (replace(_PATH, steps=({"kind": "member"},)), "/steps/0"),
        (replace(_PATH, steps=({"kind": "index", "index": "0\n"},)), "/steps/0"),
        (replace(_PATH, steps=({"kind": "each"}, {"kind": "last"})), "/steps/1"),
    ),
    ids=(
        "absent",
        "null",
        "requirement",
        "member-without-name",
        "index-line-feed",
        "unknown-step",
    ),
)
def test_a_selector_outside_the_closed_grammar_is_refused(
    changed: ReferencePath, pointer: str
) -> None:
    """An unknown allowance, requirement or step is refused at its own field.

    Parameters
    ----------
    changed : ReferencePath
        The valid selector with one change.
    pointer : str
        The field.
    """
    validate_path(_PATH, pointer=_POINTER)
    with pytest.raises(ConfigurationError) as refused:
        validate_path(changed, pointer=_POINTER)
    assert refused.value.reason.pointer == _POINTER + pointer


def test_a_selector_cannot_pass_into_another_resource_by_pointer(fixture: _Fixture) -> None:
    """A path through a JSON Pointer into an embedded resource loses that resource's base.

    The embedded resource resolves its own ``#/$defs/leaf``. The selector keeps the outer
    base, where that fragment names nothing, and is refused instead of guessing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    inner = {
        "$id": "urn:fixture-tool:embedded",
        "properties": {"leaf": {"$ref": "#/$defs/leaf"}},
        "$defs": {"leaf": _REFERENCE_SHAPE},
    }
    direct = _static(
        fixture,
        properties={"value": {"$ref": "#/$defs/shape"}},
        **{"$defs": {"shape": _REFERENCE_SHAPE}},
    )
    validate_schema_path(direct, _PATH, pointer=_POINTER)
    crossing = _static(
        fixture,
        properties={"value": {"$ref": "#/$defs/inner/properties/leaf"}},
        **{"$defs": {"inner": inner}},
    )
    with pytest.raises(ConfigurationError) as refused:
        validate_schema_path(crossing, _PATH, pointer=_POINTER)
    assert refused.value.reason.pointer == _POINTER + "/steps"


@pytest.mark.parametrize(
    ("step", "prefix"),
    (({"kind": "each"}, {}), ({"kind": "index", "index": "0"}, ["not a schema"])),
    ids=("prefix-not-a-list", "member-not-a-schema"),
)
def test_a_malformed_array_prefix_offers_no_position(
    fixture: _Fixture, step: dict[str, str], prefix: object
) -> None:
    """A ``prefixItems`` that holds no schema adds no position for an array step.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    step : dict
        The array step.
    prefix : object
        The malformed member.
    """
    path = replace(_PATH, steps=(step,))
    bound = _static(fixture)
    valid = replace(bound, schema={"type": "array", "prefixItems": [_REFERENCE_SHAPE]})
    validate_schema_path(valid, path, pointer=_POINTER)
    with pytest.raises(ConfigurationError) as refused:
        validate_schema_path(
            replace(bound, schema={"type": "array", "prefixItems": prefix}), path, pointer=_POINTER
        )
    assert refused.value.reason.pointer == _POINTER + "/steps"


def test_a_reference_hidden_in_an_unknown_keyword_is_refused_when_used(fixture: _Fixture) -> None:
    """Binding checks known schema positions; a dangling one elsewhere fails at its first use.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    static = _static(
        fixture,
        properties={"value": {"$ref": "#/x-fixture/leaf"}},
        **{"x-fixture": {"leaf": {"$ref": "#/x-fixture/absent"}}},
    )
    subject = "sha256:" + "a" * 64
    assert static.reasons({}, subject=subject) == ()
    with pytest.raises(ConfigurationError) as refused:
        static.reasons({"value": 1}, subject=subject)
    assert refused.value.reason.pointer == "/registry/entries"


def test_a_boolean_schema_has_no_subschemas() -> None:
    """A Boolean schema holds no position; an object schema yields its members."""
    assert list(subschemas(True)) == []
    assert list(subschemas({"items": True})) == [True]


@pytest.mark.parametrize("steps", (1, 2), ids=("last-step", "earlier-step"))
def test_a_boolean_schema_offers_no_position(fixture: _Fixture, steps: int) -> None:
    """A path that ends at a Boolean schema, or passes through one, selects nothing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    steps : int
        Number of member steps in the path.
    """
    path = replace(_PATH, steps=({"kind": "member", "name": "value"},) * steps)
    with pytest.raises(ConfigurationError) as refused:
        validate_schema_path(_static(fixture, properties={"value": True}), path, pointer=_POINTER)
    assert refused.value.reason.pointer == _POINTER + "/steps"


def test_a_dependency_without_its_source_is_refused(fixture: _Fixture) -> None:
    """A declared dependency whose schema was not supplied cannot be bound.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    reference = _entry(fixture.registry, _MANIFEST).schema_ref
    entry = _custom(
        fixture.registry,
        schema_dependencies=(SchemaDependency("urn:fixture-tool:dependency", reference),),
    )
    with pytest.raises(ConfigurationError) as refused:
        bind_resources(entry, {"type": "object"}, sources={}, pointer=_POINTER)
    assert refused.value.reason.pointer == _POINTER + "/schema_dependencies/0"


def test_only_the_fixed_common_schemas_are_packaged(fixture: _Fixture) -> None:
    """A name outside the fixed catalogue is refused before any file is opened.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    assert isinstance(common_schema("manifest", limits=fixture.limits), dict)
    with pytest.raises(ConfigurationError) as refused:
        common_schema("../manifest", limits=fixture.limits)
    assert refused.value.reason.pointer == "/registry/entries"


def test_bytes_an_earlier_traversal_refused_never_stand_for_a_dependency(
    fixture: _Fixture,
) -> None:
    """A budget keeps the bytes of a refused root; a dependency naming them is refused again.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    false = replace(_entry(fixture.registry, _MANIFEST).schema_ref, byte_length="1")
    registry = _extended(
        fixture.registry,
        _custom(
            fixture.registry,
            schema_dependencies=(SchemaDependency("urn:fixture-tool:dependency", false),),
        ),
    )
    budget = ReferenceBudget(fixture.limits)
    resolver = _FileResolver(fixture.population)
    closure = traverse_closure(
        (ClosureRoot(false, b"x"),), schemas={}, resolver=resolver, budget=budget, requirements=()
    )
    assert [reason.code for reason in closure.reasons] == ["reference_mismatch"]
    with pytest.raises(ConfigurationError) as refused:
        validate_registry(registry, limits=fixture.limits, budget=budget, resolver=resolver)
    assert (
        refused.value.reason.pointer
        == f"/registry/entries/{len(fixture.registry.entries)}/schema_dependencies/0/schema_ref"
    )


def test_only_the_control_positions_of_a_snapshot_name_a_target() -> None:
    """Three positions of a trust snapshot have a native target; every other has none."""
    assert control_target_schema(_SNAPSHOT, "/previous_snapshot_ref") == _SNAPSHOT
    assert control_target_schema(_SNAPSHOT, "/group_certificate_refs/0") == _CERTIFICATE
    for pointer in ("/group_certificate_refs/", "/group_certificate_refs/-1", "/other_ref"):
        assert control_target_schema(_SNAPSHOT, pointer) is None
    assert control_target_schema(_MANIFEST, "/previous_snapshot_ref") is None


@pytest.mark.parametrize(
    ("field", "digest"),
    (
        ("content_digest", "sha256:" + "a" * 64),
        ("trust_snapshot_digest", "sha256:" + "a" * 64 + "\n"),
    ),
    ids=("another-field", "digest-line-feed"),
)
def test_a_control_link_needs_an_admitted_field_and_digest(
    fixture: _Fixture, field: str, digest: str
) -> None:
    """Only the two control fields and an exact digest select a control subject.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    field, digest : str
        The refused selection.
    """
    resolver = _FileResolver(fixture.population)
    with pytest.raises(ConfigurationError) as refused:
        acquire_control_link(
            digest,
            field=cast(Any, field),
            statement_digest="sha256:" + "b" * 64,
            resolver=resolver,
            budget=ReferenceBudget(fixture.limits),
        )
    assert refused.value.reason.pointer == "/trust/control_envelopes"
    assert resolver.calls == []


def test_a_private_format_is_never_selected_by_a_received_name(fixture: _Fixture) -> None:
    """A format answers only to its own name, and a private one only to an explicit selection.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    private = load_fixed_format(_PRIVATE, pointer=_POINTER)
    native = load_fixed_format(_NATIVE, pointer=_POINTER)
    formats = {_PRIVATE: private, _NATIVE: native, "alias": native}
    assert select_subject_format(_PRIVATE, formats=formats, explicit_format=True) is private
    assert select_subject_format(_PRIVATE, formats=formats, explicit_format=False) is None
    assert select_subject_format(_NATIVE, formats=formats, explicit_format=False) is native
    assert select_subject_format("alias", formats=formats, explicit_format=False) is None
    with pytest.raises(ConfigurationError) as refused:
        load_fixed_format("unknown-format", pointer=_POINTER)
    assert refused.value.reason.pointer == _POINTER


def test_a_private_document_that_advertises_an_unknown_schema_is_refused(
    fixture: _Fixture,
) -> None:
    """The schema a reference advertises beside a private format must be a known caller schema.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    selected = replace(load_fixed_format(_PRIVATE, pointer=_POINTER), definition=True)
    document = acquire_document(b"{}", limits=fixture.limits)
    plain = replace(_schema_ref(b"{}"), media_type="application/json")
    subject = "sha256:" + "b" * 64
    assert (
        subject_format_reasons(
            selected, document, plain, formats={}, subject=subject, pointer=_POINTER
        )
        == ()
    )
    (reason,) = subject_format_reasons(
        selected,
        document,
        replace(plain, schema_id="fixture_tool.unknown.v1"),
        formats={},
        subject=subject,
        pointer=_POINTER,
    )
    assert asdict(reason) == {
        "code": "unknown_schema",
        "subject_digest": subject,
        "claim_id": None,
        "pointer": _POINTER,
        "detail": "Selected schema is not known.",
    }


def test_a_fixed_format_keeps_the_reason_of_an_invalid_utc_token() -> None:
    """A leap second that never occurred is refused at its own field with the UTC law's text."""
    reasons = load_fixed_format(_NATIVE, pointer=_POINTER).reasons(
        {"claimed_signed_at": "2026-06-01T23:59:60Z"}, subject="sha256:" + "a" * 64
    )
    assert [reason.detail for reason in reasons if reason.pointer == "/claimed_signed_at"] == [
        "No leap second occurs on the declared day."
    ]
    assert {reason.detail for reason in reasons if reason.pointer == ""} == {
        "Input violates its selected schema."
    }
