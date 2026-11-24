# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — schema positions and selected positions of reference paths

"""Check reference paths against their schema and the positions they select in content.

A caller entry declares one path over a small schema whose members are references,
nullable references, arrays and members of several types. The public ``seal`` checks
the path against the schema before reading the record and then walks the path in the
sealed record. The public ``verify`` reports a required instance that the original
manifest does not hold.
"""

import dataclasses
import hashlib
import json
from typing import Any

import pytest
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_registry_configuration_sources import (
    _CUSTOM,
    _custom,
    _extended,
    _schema,
    _schema_ref,
)
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    ConfigurationError,
    InputRefused,
    ReferencePath,
    ReferenceRequirement,
    SchemaRegistry,
    seal,
    verify,
)

_REFERENCE = {
    "type": "object",
    "properties": {
        name: {"type": "string"} for name in ("digest", "byte_length", "media_type", "digest_basis")
    },
}
_OPTIONAL = {"anyOf": [_REFERENCE, {"type": "null"}]}
_PROPERTIES: dict[str, object] = {
    "one": _OPTIONAL,
    "list": {"type": "array", "items": _OPTIONAL},
    "tuple": {"type": "array", "prefixItems": [_OPTIONAL], "items": False},
    "tail": {"type": "array", "prefixItems": [_OPTIONAL], "items": _OPTIONAL},
    "either": {
        "type": ["array", "object"],
        "prefixItems": [_OPTIONAL],
        "items": _OPTIONAL,
        "properties": {"ref": _OPTIONAL},
    },
    "mixed": {"type": ["object", "string"], "properties": {"ref": _OPTIONAL}},
    "nullable": {"type": ["object", "null"], "properties": {"ref": _OPTIONAL}},
    "plain": {"type": "object", "properties": {"text": {"type": "string"}}},
    "anything": True,
    "loop": {"$ref": "#/properties/loop"},
    "linked": {"$ref": "#/$defs/optional"},
}
_EACH = {"kind": "each"}
_FIRST = {"kind": "index", "index": "0"}
_SECOND = {"kind": "index", "index": "1"}


def _member(name: str) -> dict[str, str]:
    """Return a member step.

    Parameters
    ----------
    name : str
        The member.

    Returns
    -------
    dict
        The step.
    """
    return {"kind": "member", "name": name}


def _path(*steps: dict[str, str], **allowances: Any) -> ReferencePath:
    """Return a declared path with optional absence and null unless changed.

    Parameters
    ----------
    *steps : dict
        Its steps.
    **allowances : Any
        Changed ``absent`` or ``null`` allowances.

    Returns
    -------
    ReferencePath
        The declaration.
    """
    fields: dict[str, Any] = {"absent": "schema_optional", "null": "schema_optional", **allowances}
    return ReferencePath("custom-ref", steps, fields["absent"], fields["null"], "when_present")


def _registry(
    fixture: _Fixture, path: ReferencePath, properties: dict[str, object] | None = None
) -> SchemaRegistry:
    """Return the registry extended by a caller entry that declares one path.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    path : ReferencePath
        The declared path.
    properties : dict or None
        The entry schema's members; the shared members when None.

    Returns
    -------
    SchemaRegistry
        The extended registry.
    """
    data = _schema(
        "urn:fixture-tool:custom-record",
        properties=_PROPERTIES if properties is None else properties,
        **{"$defs": {"optional": _OPTIONAL}},
    )
    entry = _custom(
        fixture.registry, schema_bytes=data, schema_ref=_schema_ref(data), reference_paths=(path,)
    )
    return _extended(fixture.registry, entry)


def _record(value: dict[str, object]) -> bytes:
    """Return the canonical bytes of a caller record.

    Parameters
    ----------
    value : dict
        The record.

    Returns
    -------
    bytes
        Its canonical bytes.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _seal(fixture: _Fixture, registry: SchemaRegistry, data: bytes) -> None:
    """Seal a caller record, unsigned, and require its canonical content unchanged.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    registry : SchemaRegistry
        The extended registry.
    data : bytes
        The record's canonical bytes.
    """
    result = seal(
        data,
        schema_id=_CUSTOM,
        registry=registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
    )
    assert result.canonical_content == data


@pytest.mark.parametrize(
    ("steps", "value"),
    (
        ((_member("one"),), {"one": None}),
        ((_member("linked"),), {"linked": None}),
        ((_member("tuple"), _FIRST), {"tuple": [None]}),
        ((_member("tuple"), _EACH), {"tuple": [None]}),
        ((_member("tail"), _SECOND), {"tail": [None, None]}),
        ((_member("list"), _FIRST), {"list": [None]}),
        ((_member("list"), _FIRST), {"list": []}),
        ((_member("list"), _EACH), {"list": [None, None]}),
        ((_member("nullable"), _member("ref")), {"nullable": None}),
        ((_member("either"), _member("ref")), {}),
    ),
    ids=(
        "member",
        "member-through-a-local-reference",
        "index-into-prefix-items",
        "each-over-prefix-items",
        "index-past-prefix-items-into-items",
        "index-present-and-null",
        "index-absent",
        "each-over-nulls",
        "null-before-the-last-step",
        "absent-before-the-last-step",
    ),
)
def test_path_to_a_known_reference_position_seals(
    fixture: _Fixture, steps: tuple[dict[str, str], ...], value: dict[str, object]
) -> None:
    """A path that ends at a schema reference seals every record its allowances admit.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    steps : tuple of dict
        The declared path's steps.
    value : dict
        The sealed record.
    """
    _seal(fixture, _registry(fixture, _path(*steps)), _record(value))


@pytest.mark.parametrize(
    "steps",
    (
        (_member("absent"),),
        (_member("plain"),),
        (_member("anything"),),
        (_member("loop"),),
        (_member("tuple"), _SECOND),
        (_member("one"), _FIRST),
        (_member("one"), _EACH),
    ),
    ids=(
        "member-the-schema-does-not-declare",
        "member-that-is-no-reference",
        "member-whose-schema-is-true",
        "member-whose-schema-refers-to-itself",
        "index-past-prefix-items-without-items",
        "index-into-a-schema-that-is-no-array",
        "each-over-a-schema-that-is-no-array",
    ),
)
def test_path_to_no_known_reference_position_is_refused(
    fixture: _Fixture, steps: tuple[dict[str, str], ...]
) -> None:
    """A path that leaves the schema or ends elsewhere than at a reference is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    steps : tuple of dict
        The declared path's steps.
    """
    with pytest.raises(ConfigurationError) as refused:
        _seal(fixture, _registry(fixture, _path(*steps)), _record({}))
    assert refused.value.reason.pointer == "/registry/entries/8/reference_paths/0/steps"


@pytest.mark.parametrize(
    ("member", "steps", "suffix"),
    (
        ({"$ref": "#/$defs/absent"}, (_member("odd"),), "/schema_dependencies"),
        (
            {"type": "array", "prefixItems": 3, "items": _OPTIONAL},
            (_member("odd"), _EACH),
            "/schema_bytes",
        ),
        (
            {"type": "array", "prefixItems": [3], "items": _OPTIONAL},
            (_member("odd"), _FIRST),
            "/schema_bytes",
        ),
    ),
    ids=(
        "reference-to-no-definition",
        "prefix-items-not-an-array",
        "prefix-item-not-a-schema",
    ),
)
def test_schema_the_path_check_cannot_read_is_refused_before_any_path(
    fixture: _Fixture, member: dict[str, object], steps: tuple[dict[str, str], ...], suffix: str
) -> None:
    """An unresolvable reference or a schema outside its dialect is refused before paths.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    member : dict
        The schema of the path's member.
    steps : tuple of dict
        The declared path's steps.
    suffix : str
        The refused field of the entry.
    """
    registry = _registry(fixture, _path(*steps), {"odd": member})
    with pytest.raises(ConfigurationError) as refused:
        _seal(fixture, registry, _record({}))
    assert refused.value.reason.pointer == "/registry/entries/8" + suffix


@pytest.mark.parametrize(
    ("steps", "allowances", "value", "code", "pointer"),
    (
        ((_member("one"),), {"null": "refuse"}, {"one": None}, "scope_missing", "/one"),
        ((_member("one"),), {"absent": "refuse"}, {}, "scope_missing", "/one"),
        ((_member("mixed"), _member("ref")), {}, {"mixed": "text"}, "invalid_schema", "/mixed"),
        ((_member("either"), _member("ref")), {}, {"either": []}, "invalid_schema", "/either"),
        ((_member("either"), _FIRST), {}, {"either": {}}, "invalid_schema", "/either"),
        ((_member("either"), _EACH), {}, {"either": {}}, "invalid_schema", "/either"),
    ),
    ids=(
        "null-the-path-refuses",
        "absence-the-path-refuses",
        "member-of-a-string",
        "member-of-an-array",
        "index-of-an-object",
        "each-of-an-object",
    ),
)
def test_selected_position_the_path_does_not_admit_is_refused(
    fixture: _Fixture,
    steps: tuple[dict[str, str], ...],
    allowances: dict[str, str],
    value: dict[str, object],
    code: str,
    pointer: str,
) -> None:
    """A refused null or absence, or a parent of another type, is refused at its position.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    steps : tuple of dict
        The declared path's steps.
    allowances : dict
        Changed allowances of the path.
    value : dict
        The sealed record.
    code : str
        Expected reason code.
    pointer : str
        Expected position in the record.
    """
    data = _record(value)
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, _registry(fixture, _path(*steps, **allowances)), data)
    reason = refused.value.reason
    assert (reason.code, reason.subject_digest, reason.pointer) == (
        code,
        "sha256:" + hashlib.sha256(data).hexdigest(),
        pointer,
    )


@pytest.mark.parametrize(
    ("path_id", "instances", "pointer"),
    (
        ("author-ref-3", None, None),
        ("author-ref-3", ("/claims/0/scope/conditions_ref",), None),
        ("author-ref-3", ("/claims/7/scope/conditions_ref",), "/claims/7/scope/conditions_ref"),
        ("author-ref-6", None, "/claims/0/measurement"),
        ("author-ref-10", None, "/derived_from"),
    ),
    ids=(
        "every-scope-condition",
        "the-first-scope-condition",
        "a-claim-the-manifest-does-not-hold",
        "every-measurement-target-where-no-claim-has-a-measurement",
        "every-derivation-of-an-empty-list",
    ),
)
def test_required_instances_must_be_observed(
    fixture: _Fixture, path_id: str, instances: tuple[str, ...] | None, pointer: str | None
) -> None:
    """A required instance the manifest does not hold makes the verification ineligible.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    path_id : str
        The manifest's declared path.
    instances : tuple of str or None
        The required instances, or every instance.
    pointer : str or None
        The reported missing position, or None when every required instance is held.
    """
    subject = "sha256:" + hashlib.sha256(fixture.content).hexdigest()
    requirement = ReferenceRequirement(subject, _MANIFEST, path_id, instances)
    report = verify(
        fixture.content,
        schema_id=_MANIFEST,
        envelopes=(fixture.evidence,),
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
        policy=dataclasses.replace(_policy(), required_reference_paths=(requirement,)),
        trust=fixture.trust,
    )
    missing = [
        reason.pointer
        for reason in report.reasons
        if reason.code == "scope_missing" and reason.subject_digest == subject
    ]
    assert missing == ([] if pointer is None else [pointer])
    assert report.common_eligibility == ("eligible" if pointer is None else "refused")
