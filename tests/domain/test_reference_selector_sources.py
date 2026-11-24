# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — reference path declarations and selector instances

"""Refuse malformed reference path declarations and selector instances at their pointers.

Registry path declarations are checked when the public ``seal`` validates the registry:
first each entry against the registry snapshot schema, then each declaration's closed
grammar. Policy instances are checked against their selected path when the public
``verify`` validates the policy. Each case changes one declaration or instance of the
original current verification fixture.
"""

import dataclasses
from typing import Any

import pytest
from tests.domain.test_caller_configuration_sources import _policy, _verify
from tests.domain.test_registry_configuration_sources import (
    _custom,
    _entry,
    _extended,
    _replace,
    _schema,
    _schema_ref,
    _seal,
)
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture

from evidence_manifest_toolkit import (
    ConfigurationError,
    ReferencePath,
    ReferenceRequirement,
    SchemaRegistry,
)

_REFERENCE = {
    "type": "object",
    "properties": {
        name: {"type": "string"} for name in ("digest", "byte_length", "media_type", "digest_basis")
    },
}
_DECLARATION: dict[str, Any] = {
    "path_id": "custom-ref",
    "steps": ({"kind": "member", "name": "payload_ref"},),
    "absent": "schema_optional",
    "null": "schema_optional",
    "requirement": "when_present",
}
_GRAMMAR_REFUSALS: dict[str, tuple[dict[str, Any], str]] = {
    "reserved-path-identifier": ({"path_id": "typed-control:certificate"}, "/path_id"),
    "member-name-not-unicode": (
        {"steps": ({"kind": "member", "name": "\ud800"},)},
        "/steps/0/name",
    ),
    "index-with-a-trailing-line-break": (
        {"steps": ({"kind": "index", "index": "0\n"},)},
        "/steps/0",
    ),
}
_ENTRY_SCHEMA_REFUSALS: dict[str, dict[str, Any]] = {
    "absent-not-an-allowance": {"absent": "omit"},
    "null-not-an-allowance": {"null": "allow"},
    "requirement-not-a-mode": {"requirement": "always"},
    "member-step-with-an-index": {
        "steps": ({"kind": "member", "name": "payload_ref", "index": "0"},)
    },
    "index-with-a-leading-zero": {"steps": ({"kind": "index", "index": "01"},)},
    "each-step-with-a-name": {"steps": ({"kind": "each", "name": "items"},)},
    "unknown-step-kind": {"steps": ({"kind": "wildcard"},)},
}


def _declaring(fixture: _Fixture, **changes: Any) -> SchemaRegistry:
    """Return the registry extended by a caller entry with one changed path declaration.

    The entry's schema has a ``payload_ref`` member whose properties are those of a blob
    reference, so the unchanged declaration addresses a known reference position.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    **changes : Any
        Changed declaration fields, possibly outside their declared types.

    Returns
    -------
    SchemaRegistry
        The extended registry.
    """
    fields = {**_DECLARATION, **changes}
    path = ReferencePath(
        fields["path_id"], fields["steps"], fields["absent"], fields["null"], fields["requirement"]
    )
    data = _schema("urn:fixture-tool:custom-record", properties={"payload_ref": _REFERENCE})
    entry = _custom(
        fixture.registry, schema_bytes=data, schema_ref=_schema_ref(data), reference_paths=(path,)
    )
    return _extended(fixture.registry, entry)


def test_the_unchanged_declaration_seals(fixture: _Fixture) -> None:
    """The declaration every malformed case starts from extends the registry and seals.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    _seal(fixture, _declaring(fixture))


@pytest.mark.parametrize("case", tuple(_GRAMMAR_REFUSALS))
def test_declaration_outside_the_path_grammar_is_refused_at_its_field(
    fixture: _Fixture, case: str
) -> None:
    """A declaration the entry schema admits but the closed path grammar does not is refused.

    The entry schema admits a reserved path identifier and a member name that is not
    Unicode, and its index pattern, which is searched, admits a trailing line break.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The malformed declaration.
    """
    changes, suffix = _GRAMMAR_REFUSALS[case]
    with pytest.raises(ConfigurationError) as refused:
        _seal(fixture, _declaring(fixture, **changes))
    assert refused.value.reason.pointer == "/registry/entries/8/reference_paths/0" + suffix


@pytest.mark.parametrize("case", tuple(_ENTRY_SCHEMA_REFUSALS))
def test_declaration_outside_the_entry_schema_is_refused_at_its_entry(
    fixture: _Fixture, case: str
) -> None:
    """A declaration the registry snapshot schema does not admit is refused at its entry.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The malformed declaration.
    """
    with pytest.raises(ConfigurationError) as refused:
        _seal(fixture, _declaring(fixture, **_ENTRY_SCHEMA_REFUSALS[case]))
    assert refused.value.reason.pointer == "/registry/entries/8"


def _each_path(fixture: _Fixture) -> ReferencePath:
    """Return the manifest's declared path that selects each claim's scope conditions.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.

    Returns
    -------
    ReferencePath
        The declared path with an each step.
    """
    path = next(
        path
        for path in _entry(fixture.registry, _MANIFEST).reference_paths
        if any(step.get("kind") == "each" for step in path.steps)
    )
    assert [dict(step) for step in path.steps] == [
        {"kind": "member", "name": "claims"},
        {"kind": "each"},
        {"kind": "member", "name": "scope"},
        {"kind": "member", "name": "conditions_ref"},
    ]
    return path


def _refused_instance(fixture: _Fixture, path_id: str, instance: str) -> str | None:
    """Return the configuration pointer of a verification that requires one instance.

    Parameters
    ----------
    fixture : _Fixture
        Library inputs, whose registry declares the path.
    path_id : str
        The manifest's path.
    instance : str
        The required instance.

    Returns
    -------
    str or None
        The refused configuration pointer.
    """
    requirement = ReferenceRequirement(
        fixture.trust.current_snapshot_ref.digest, _MANIFEST, path_id, (instance,)
    )
    with pytest.raises(ConfigurationError) as refused:
        _verify(
            fixture,
            trust=fixture.trust,
            policy=dataclasses.replace(_policy(), required_reference_paths=(requirement,)),
        )
    return refused.value.reason.pointer


@pytest.mark.parametrize(
    "instance",
    (
        "claims/0/scope/conditions_ref",
        "/claims/~2/scope/conditions_ref",
        "/claims/\ud800/scope/conditions_ref",
        "",
        "/claims/0/scope",
        "/claims/first/scope/conditions_ref",
        "/claims/0/scope/conditions",
    ),
    ids=(
        "not-a-pointer",
        "invalid-escape",
        "token-not-unicode",
        "empty-pointer",
        "shorter-than-the-path",
        "each-token-not-an-index",
        "member-token-not-the-name",
    ),
)
def test_selector_instance_outside_its_path_is_refused(fixture: _Fixture, instance: str) -> None:
    """A policy instance that is no literal member of its declared each-path is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    instance : str
        The required instance.
    """
    pointer = _refused_instance(fixture, _each_path(fixture).path_id, instance)
    assert pointer == "/policy/required_reference_paths/0/instances"


def test_selector_index_token_must_equal_the_declared_index(fixture: _Fixture) -> None:
    """An instance of an index path must name exactly the declared index.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    each = _each_path(fixture)
    first = dataclasses.replace(
        each,
        path_id=each.path_id + "-first",
        steps=tuple(
            {"kind": "index", "index": "0"} if step.get("kind") == "each" else step
            for step in each.steps
        ),
    )
    paths = _entry(fixture.registry, _MANIFEST).reference_paths
    registry = _replace(fixture.registry, _MANIFEST, reference_paths=(*paths, first))
    changed = dataclasses.replace(fixture, registry=registry)
    pointer = _refused_instance(changed, first.path_id, "/claims/1/scope/conditions_ref")
    assert pointer == "/policy/required_reference_paths/0/instances"
