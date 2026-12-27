# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — caller schema documents and their resources

"""Refuse a caller schema outside its dialect or resources, and admit what the dialect allows.

A caller registry entry carries one schema per case and the public ``seal`` seals a small
record under it. A schema that is no object or boolean, names another dialect or requires an
unknown vocabulary is refused at its bytes, as is one whose property or applicator
member is no schema. A reference to an undeclared resource, a
dependency named with a fragment, and a dependency that claims the schema's own identity
are refused at the dependencies. An optional unknown vocabulary and a repeated identical
dependency are admitted. A record value that the UTC format check refuses is refused at
its position with that check's reason. A pattern's ``$`` stands for the end of the text, so a
final line feed is refused in a value and in a member name; an escaped ``$`` and one inside a
character class stay plain characters, and constants and the comments of a pattern stay unchanged.
The same holds for a pattern that only a reference reaches, wherever the schema keeps it.
"""

import json

import pytest
from tests.domain.test_registry_configuration_sources import (
    _CUSTOM,
    _custom,
    _entry,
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
    SchemaDependency,
    SchemaRegistry,
    seal,
)

_DIALECT = "https://json-schema.org/draft/2020-12/schema"


def _bytes(value: object) -> bytes:
    """Return compact sorted JSON bytes.

    Parameters
    ----------
    value : object
        The value.

    Returns
    -------
    bytes
        Its bytes.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _registry(
    fixture: _Fixture, schema: bytes, dependencies: tuple[SchemaDependency, ...] = ()
) -> SchemaRegistry:
    """Return the registry extended by a caller entry with the given schema bytes.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    schema : bytes
        The entry's schema bytes.
    dependencies : tuple of SchemaDependency
        The entry's declared dependencies.

    Returns
    -------
    SchemaRegistry
        The extended registry.
    """
    entry = _custom(
        fixture.registry,
        schema_bytes=schema,
        schema_ref=_schema_ref(schema),
        schema_dependencies=dependencies,
    )
    return _extended(fixture.registry, entry)


def _seal(fixture: _Fixture, registry: SchemaRegistry, record: bytes = b"{}") -> bytes:
    """Seal a record of the caller schema, unsigned.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    registry : SchemaRegistry
        The extended registry.
    record : bytes
        The record.

    Returns
    -------
    bytes
        The sealed canonical content.
    """
    result = seal(
        record,
        schema_id=_CUSTOM,
        registry=registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
    )
    return result.canonical_content


def _manifest_dependency(fixture: _Fixture, uri: str) -> SchemaDependency:
    """Return a dependency on the toolkit's manifest schema under the given URI.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    uri : str
        The dependency's URI.

    Returns
    -------
    SchemaDependency
        The dependency.
    """
    return SchemaDependency(uri, _entry(fixture.registry, _MANIFEST).schema_ref)


def _manifest_id(fixture: _Fixture) -> str:
    """Return the toolkit manifest schema's ``$id``.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.

    Returns
    -------
    str
        The identifier.
    """
    identifier: str = json.loads(_entry(fixture.registry, _MANIFEST).schema_bytes)["$id"]
    return identifier


@pytest.mark.parametrize(
    "schema",
    (
        [],
        3,
        {
            "$schema": "https://json-schema.org/draft/2019-09/schema",
            "$id": "urn:x",
            "type": "object",
        },
        {"$schema": _DIALECT, "$id": "urn:x", "$vocabulary": [], "type": "object"},
        {"$schema": _DIALECT, "$id": "urn:x", "$vocabulary": {"urn:other": True}, "type": "object"},
        {"$schema": _DIALECT, "$id": "urn:x", "type": "object", "properties": {"x": 3}},
        {"$schema": _DIALECT, "$id": "urn:x", "allOf": [3]},
    ),
    ids=(
        "an-array",
        "a-number",
        "another-dialect",
        "vocabularies-not-an-object",
        "an-unknown-required-vocabulary",
        "a-property-that-is-no-schema",
        "an-applicator-member-that-is-no-schema",
    ),
)
def test_a_schema_outside_its_dialect_is_refused_at_its_bytes(
    fixture: _Fixture, schema: object
) -> None:
    """A schema that is no object or boolean, is outside its dialect or holds a non-schema is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    schema : object
        The schema document.
    """
    with pytest.raises(ConfigurationError) as refused:
        _seal(fixture, _registry(fixture, _bytes(schema)))
    assert refused.value.reason.pointer == "/registry/entries/8/schema_bytes"


def test_an_optional_unknown_vocabulary_is_admitted(fixture: _Fixture) -> None:
    """A vocabulary the schema declares as optional does not need to be known.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    schema = {
        "$schema": _DIALECT,
        "$id": "urn:x",
        "$vocabulary": {"urn:other": False},
        "type": "object",
    }
    assert _seal(fixture, _registry(fixture, _bytes(schema))) == b"{}"


def test_a_reference_to_an_undeclared_resource_is_refused(fixture: _Fixture) -> None:
    """A schema reference to a resource that no dependency declares is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    schema = {"$schema": _DIALECT, "$id": "urn:x", "$ref": "urn:other#/x"}
    with pytest.raises(ConfigurationError) as refused:
        _seal(fixture, _registry(fixture, _bytes(schema)))
    assert refused.value.reason.pointer == "/registry/entries/8/schema_dependencies"


@pytest.mark.parametrize(
    ("case", "pointer"),
    (
        ("uri-with-a-fragment", "/registry/entries/8/schema_dependencies/0"),
        ("uri-is-the-schema-identity", "/registry/entries/8/schema_dependencies"),
    ),
)
def test_a_malformed_dependency_is_refused(fixture: _Fixture, case: str, pointer: str) -> None:
    """A dependency named with a fragment, or under the schema's own identity, is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The malformed dependency.
    pointer : str
        Expected configuration pointer.
    """
    identifier = _manifest_id(fixture)
    if case == "uri-with-a-fragment":
        schema = _schema("urn:fixture-tool:custom-record")
        dependency = _manifest_dependency(fixture, identifier + "#fragment")
    else:
        schema = _bytes({"$schema": _DIALECT, "$id": identifier, "type": "object"})
        dependency = _manifest_dependency(fixture, identifier)
    with pytest.raises(ConfigurationError) as refused:
        _seal(fixture, _registry(fixture, schema, (dependency,)))
    assert refused.value.reason.pointer == pointer


def test_a_repeated_identical_dependency_is_admitted(fixture: _Fixture) -> None:
    """The same dependency declared twice is admitted once.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    dependency = _manifest_dependency(fixture, _manifest_id(fixture))
    registry = _registry(
        fixture, _schema("urn:fixture-tool:custom-record"), (dependency, dependency)
    )
    assert _seal(fixture, registry) == b"{}"


def test_a_value_the_utc_format_refuses_is_refused_at_its_position(fixture: _Fixture) -> None:
    """A date-time value with impossible calendar fields is refused by the UTC format check.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    schema = {
        "$schema": _DIALECT,
        "$id": "urn:x",
        "type": "object",
        "properties": {"at": {"type": "string", "format": "date-time"}},
    }
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, _registry(fixture, _bytes(schema)), _bytes({"at": "2026-13-40T99:00:00Z"}))
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (
        "invalid_schema",
        "/at",
        "Invalid UTC calendar fields.",
    )


_SHAPES = {
    "$defs": {"word": {"type": "string", "pattern": "^[a-z]+$"}},
    "definitions": {"former": {"type": "string", "pattern": "^[a-z]+$"}},
    "properties": {
        "word": {"$ref": "#/$defs/word"},
        "former": {"$ref": "#/definitions/former"},
        "choice": {"anyOf": [{"pattern": "^(a|b$)"}, {"const": "^c$"}]},
        "list": {"items": {"pattern": "^[0-9]+$"}},
        "price": {"pattern": "^[0-9]+ \\$$"},
        "sign": {"pattern": "^[$%]$"},
        "bracket": {"pattern": "^[]$]$"},
        "remark": {"pattern": "(?#cost in $)^[a-z]+$"},
        "lines": {"pattern": "(?m)^[a-z]+$"},
    },
    "patternProperties": {"^x-[a-z]+$": {"type": "string"}},
    "additionalProperties": False,
}


@pytest.mark.parametrize(
    ("record", "pointer"),
    (
        ({"word": "abc\n"}, "/word"),
        ({"former": "abc\n"}, "/former"),
        ({"choice": "b\n"}, "/choice"),
        ({"list": ["1", "2\n"]}, "/list/1"),
        ({"price": "5 $\n"}, "/price"),
        ({"sign": "$\n"}, "/sign"),
        ({"bracket": "]\n"}, "/bracket"),
        ({"remark": "abc\n"}, "/remark"),
        ({"lines": "abc\n1"}, "/lines"),
        ({"x-a\n": "value"}, ""),
    ),
    ids=(
        "value",
        "former-keyword",
        "choice",
        "list",
        "escaped",
        "class",
        "bracket",
        "comment",
        "inner-line",
        "member-name",
    ),
)
def test_a_final_line_feed_is_refused_where_a_pattern_ends(
    fixture: _Fixture, record: dict[str, object], pointer: str
) -> None:
    """A text with a line feed after the end that a caller's pattern states is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    record : dict
        The record with one line feed.
    pointer : str
        Expected position.
    """
    schema = {"$schema": _DIALECT, "$id": "urn:x", "type": "object", **_SHAPES}
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, _registry(fixture, _bytes(schema)), _bytes(record))
    assert (refused.value.reason.code, refused.value.reason.pointer) == ("invalid_schema", pointer)


def test_the_same_patterns_admit_the_text_without_it(fixture: _Fixture) -> None:
    """Every pattern admits its plain text, a dollar sign as a character, and an equal constant.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    schema = {"$schema": _DIALECT, "$id": "urn:x", "type": "object", **_SHAPES}
    record = {
        "bracket": "$",
        "choice": "^c$",
        "former": "abc",
        "lines": "abc",
        "list": ["1", "2"],
        "price": "5 $",
        "remark": "abc",
        "sign": "$",
        "word": "abc",
        "x-a": "value",
    }
    data = _bytes(record)
    assert _seal(fixture, _registry(fixture, _bytes(schema)), data) == data


_WORD = {"type": "string", "pattern": "^[a-z]+$"}
_ELSEWHERE = {
    "x-common": {"word": _WORD, "pattern": _WORD, "list": [_WORD], "patternProperties": [_WORD]},
    "dependencies": {"const": _WORD, "word": ["other"]},
    "contentSchema": _WORD,
    "default": {"word": _WORD},
}


@pytest.mark.parametrize(
    "target",
    (
        "/x-common/word",
        "/x-common/pattern",
        "/x-common/list/0",
        "/x-common/patternProperties/0",
        "/dependencies/const",
        "/contentSchema",
        "/default/word",
    ),
)
def test_a_pattern_that_only_a_reference_reaches_ends_with_the_text(
    fixture: _Fixture, target: str
) -> None:
    """A pattern outside the places where the dialect looks for a schema ends with the text too.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    target : str
        The place in the caller's schema that the record's member refers to.
    """
    members = {"properties": {"at": {"$ref": "#" + target}}}
    schema = {"$schema": _DIALECT, "$id": "urn:x", "type": "object", **_ELSEWHERE, **members}
    registry = _registry(fixture, _bytes(schema))
    data = _bytes({"at": "abc"})
    assert _seal(fixture, registry, data) == data
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, registry, _bytes({"at": "abc\n"}))
    assert (refused.value.reason.code, refused.value.reason.pointer) == ("invalid_schema", "/at")


@pytest.mark.parametrize("keyword", ("const", "enum"))
def test_a_constant_that_looks_like_a_schema_stays_what_it_is(
    fixture: _Fixture, keyword: str
) -> None:
    """A record that repeats a constant with a member ``pattern`` is admitted.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    keyword : str
        The keyword that compares the record with the constant.
    """
    constant = {"at": {"pattern": "^a$"}}
    selected = constant if keyword == "const" else [constant]
    data = _bytes(constant)
    schema = {"$schema": _DIALECT, "$id": "urn:x", keyword: selected}
    assert _seal(fixture, _registry(fixture, _bytes(schema)), data) == data
