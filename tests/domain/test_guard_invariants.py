# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — behaviour that the excluded guards rely on

"""Prove why no input reaches the guards that ``docs/coverage-debt.md`` registers.

Each test exercises the check that comes before a guard. If one of these tests fails, the
guard behind it has become reachable and needs a test of its own instead of an exclusion.
"""

import json
from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_software_sources import _software_table
from tests.domain.test_successor_provider_boundary import _stored
from tests.domain.test_successor_signing import _fields
from tests.domain.test_successor_source_contracts import _caller_value, witness_value
from tests.domain.test_successor_trust import _callers, _sources
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    BlobRef,
    ConfigurationError,
    InputRefused,
    Limits,
    ReferenceRequirement,
    Utc,
    canonicalize_json,
    verify,
)
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._claims import claim_inventory, claim_obligations
from evidence_manifest_toolkit._cli import main
from evidence_manifest_toolkit._codecs import DECIMAL_PATTERN, decode_reference
from evidence_manifest_toolkit._format_sources import acquire_fixed_source, close_fixed_sources
from evidence_manifest_toolkit._invocation_wire import successor_trust_value
from evidence_manifest_toolkit._json import parse_document
from evidence_manifest_toolkit._policy_selection import acquire_policy_selection
from evidence_manifest_toolkit._reference_paths import select_positions
from evidence_manifest_toolkit._registry import validate_registry
from evidence_manifest_toolkit._registry_types import ReferencePath
from evidence_manifest_toolkit._software_sources import acquire_software_sources
from evidence_manifest_toolkit._successor_format_bindings import FORMAT_BINDINGS
from evidence_manifest_toolkit._successor_formats import load_fixed_format

_LIMITS = Limits(4194304, 4194304, 67108864, 2048, 32, 96)
_SUBJECT = "sha256:" + "a" * 64
_CLAIMED = BlobRef("sha256:" + "c" * 64, "2", "application/json", "raw_bytes")
_WITNESS = "autonomous-evaluation-clock-witness-source-r4"
_NOT_A_DECIMAL = (
    "",
    "01",
    "-1",
    "+1",
    " 1",
    "1 ",
    "1\n",
    "1\n\n",
    "1.0",
    "1e1",
    "\uff11",
)
_NOT_A_DIGEST = ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64, "a" * 64 + "\n", "\n" + "a" * 64)


def test_the_parser_yields_only_json_values() -> None:
    """Every member name is a string and every value has one of the six JSON types."""
    value = parse_document(b'{"a":[null,true,false,0,-1,1.5e3,"s",{},[]]}', limits=_LIMITS)
    assert value == {"a": [None, True, False, 0.0, -1.0, 1500.0, "s", {}, []]}
    for data in (b"{1:2}", b"{null:2}", b"undefined", b"'s'"):
        with pytest.raises(InputRefused) as caught:
            parse_document(data, limits=_LIMITS)
        assert caught.value.reason.code == "invalid_json"


@pytest.mark.parametrize(
    "token",
    ("9007199254740993", "1e400", "-1e400", "NaN", "Infinity", '"\\ud800"', '{"\\udfff":0}'),
)
def test_a_value_without_a_canonical_form_is_refused_by_the_parser(token: str) -> None:
    """Numbers and strings that RFC 8785 cannot represent never reach the canonical writer.

    Parameters
    ----------
    token : str
        The refused JSON text.
    """
    with pytest.raises(InputRefused):
        parse_document(token.encode("ascii"), limits=_LIMITS)
    for admitted in (b"9007199254740992", b"1.7976931348623157e308", b"5e-324", b"-0"):
        assert canonicalize_json(admitted, limits=_LIMITS)


_COMMON = ("--content", "--registry", "--objects", "--limits")
_COMMANDS = {
    "seal": ("--schema-id", "--output", *_COMMON),
    "verify": ("--schema-id", "--policy", "--trust", "--report", *_COMMON),
    "verify-self-bound": ("--schema-id", "--declaration", "--request", "--report", *_COMMON),
    "inspect": ("--content", "--limits", "--report"),
    "diff": ("--left", "--right", "--limits", "--report"),
}


@pytest.mark.parametrize(
    ("command", "missing"),
    [(command, option) for command, options in _COMMANDS.items() for option in options],
)
def test_the_parser_requires_every_path_that_an_operation_reads(
    command: str, missing: str, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """A command without one required path ends before any operation starts.

    Parameters
    ----------
    command : str
        The command.
    missing : str
        The left-out option.
    tmp_path : Path
        Owned empty directory that every path names a missing entry of.
    capfd : pytest.CaptureFixture
        Captured standard output.
    """
    arguments = [command]
    for option in _COMMANDS[command]:
        if option != missing:
            arguments += [option, str(tmp_path / "absent")]
    assert main(arguments) == 4
    (reason,) = json.loads(capfd.readouterr().out)["reasons"]
    assert (reason["code"], reason["detail"]) == (
        "configuration_error",
        "Invalid command invocation.",
    )
    assert not list(tmp_path.iterdir())


def test_no_document_contains_its_own_digest(tmp_path: Path) -> None:
    """A document that a resolver returns for its own child reference is a mismatch, no cycle.

    Parameters
    ----------
    tmp_path : Path
        Owned source directory.
    """
    witness = _stored(witness_value(dict(_CLAIMED.to_mapping())), tmp_path)
    stored = tmp_path / witness.digest[7:]
    resolver = _FileResolver(
        {witness.digest + "|raw_bytes": stored, _CLAIMED.digest + "|raw_bytes": stored}
    )
    budget = ReferenceBudget(_LIMITS)
    source = acquire_fixed_source(
        witness,
        format_name=_WITNESS,
        formats={},
        resolver=resolver,
        budget=budget,
        subject=_SUBJECT,
        pointer="/clock",
    )
    assert source.source.document is not None
    result = close_fixed_sources((source,), formats={}, resolver=resolver, budget=budget)
    assert {reason.code for reason in result.reasons} == {"reference_mismatch"}


def test_no_software_table_precedes_itself(tmp_path: Path) -> None:
    """A table that a resolver returns for its own predecessor reference is a mismatch.

    Parameters
    ----------
    tmp_path : Path
        Owned source directory.
    """
    binding, references, _ = _sources()
    caller = _callers(binding, references, "current")[1]
    table = _software_table(
        references[0],
        tmp_path,
        sequence=caller.accepted_authorization_sequence_floor,
        previous=_CLAIMED,
    )
    stored = tmp_path / table.digest[7:]
    with pytest.raises(InputRefused) as caught:
        acquire_software_sources(
            replace(caller, software_authorization_ref=table),
            authority_rule_reference=references[0],
            policy_subject=_SUBJECT,
            formats={},
            resolver=_FileResolver(
                {table.digest + "|raw_bytes": stored, _CLAIMED.digest + "|raw_bytes": stored}
            ),
            budget=ReferenceBudget(_LIMITS),
        )
    assert caught.value.reason.code == "reference_mismatch"


@pytest.mark.parametrize(
    ("step", "document", "pointer"),
    (
        ({"kind": "member", "name": "a"}, "{}", "/a"),
        ({"kind": "member", "name": "a"}, '{"a":null}', "/a"),
        ({"kind": "index", "index": "0"}, "[]", "/0"),
        ({"kind": "each"}, "[]", ""),
        ({"kind": "each"}, "[null]", "/0"),
    ),
    ids=("absent-member", "null-member", "absent-index", "empty-array", "null-element"),
)
def test_a_required_path_ends_at_a_position_or_a_refusal(
    step: dict[str, str], document: str, pointer: str
) -> None:
    """A path whose every instance is required never ends without a selected position.

    Parameters
    ----------
    step : dict
        The path's only step.
    document : str
        The document, in which the step selects nothing.
    pointer : str
        Position of the refusal.
    """
    path = ReferencePath("path", (step,), "schema_optional", "schema_optional", "when_present")
    with pytest.raises(InputRefused) as caught:
        select_positions(
            json.loads(document),
            path,
            subject_digest=_SUBJECT,
            requirements=(ReferenceRequirement(_SUBJECT, "schema", "path", None),),
        )
    assert (caught.value.reason.code, caught.value.reason.pointer) == ("scope_missing", pointer)


@pytest.mark.parametrize(
    "instant",
    (
        "2026-10-03T23:59:60Z",
        "2026-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-10-03T24:00:00Z",
        "2026-10-03T12:00:00Z\n",
        "2026-10-03 12:00:00Z",
        "Z",
    ),
)
def test_the_caller_grammar_refuses_every_instant_that_utc_refuses(instant: str) -> None:
    """The caller format applies the same UTC law as the value type that follows it.

    Parameters
    ----------
    instant : str
        The refused token.
    """
    with pytest.raises(InputRefused):
        Utc(instant)
    value = _caller_value()
    grammar = load_fixed_format(value["namespace"], pointer="/trust")
    grammar.validate_configuration(value, pointer="/trust")
    value["evaluation_time"] = instant
    with pytest.raises(ConfigurationError) as caught:
        grammar.validate_configuration(value, pointer="/trust")
    assert caught.value.reason.pointer == "/trust/evaluation_time"


@pytest.mark.parametrize("text", _NOT_A_DECIMAL)
@pytest.mark.parametrize(
    ("caller", "name"),
    ((1, "accepted_authorization_sequence_floor"), (2, "accepted_authority_sequence_floor")),
    ids=("software", "delegated"),
)
def test_the_caller_grammar_refuses_every_floor_that_is_no_decimal(
    caller: int, name: str, text: str
) -> None:
    """The caller format states the decimal form that the check behind it repeats.

    Parameters
    ----------
    caller : int
        Position of the caller class that holds the floor.
    name : str
        The floor's field.
    text : str
        A text outside the decimal form.
    """
    binding, references, _ = _sources()
    value = successor_trust_value(_callers(binding, references, "current")[caller])
    grammar = load_fixed_format(str(value["namespace"]), pointer="/trust")
    grammar.validate_configuration(value, pointer="/trust")
    assert DECIMAL_PATTERN.fullmatch(text) is None
    with pytest.raises(ConfigurationError) as caught:
        grammar.validate_configuration({**value, name: text}, pointer="/trust")
    assert caught.value.reason.pointer == "/trust/" + name


@pytest.mark.parametrize(
    ("name", "text"),
    (
        *(("content_byte_length", text) for text in _NOT_A_DECIMAL),
        *(("content_digest", "sha256:" + text) for text in _NOT_A_DIGEST),
        ("content_digest", "ed25519:" + "a" * 64),
        *(("signer_key_id", "ed25519:" + text) for text in _NOT_A_DIGEST),
        ("signer_key_id", "sha256:" + "a" * 64),
    ),
)
def test_the_statement_grammar_refuses_every_text_outside_the_identifier_forms(
    fixture: _Fixture, name: str, text: str
) -> None:
    """The statement format states the three forms that the checks behind it repeat.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    name : str
        The statement field.
    text : str
        A text outside the form of the field.
    """
    grammar = load_fixed_format("evidence_manifest_toolkit.signed_statement.v2", pointer="")
    value = {
        **_fields(fixture),
        "content_schema_id": _MANIFEST,
        "content_digest": _SUBJECT,
        "content_byte_length": "1",
    }
    grammar.validate_configuration(value, pointer="")
    with pytest.raises(ConfigurationError) as caught:
        grammar.validate_configuration({**value, name: text}, pointer="")
    assert caught.value.reason.pointer == "/" + name


def _path_ends(root: Any, node: Any, steps: tuple[Mapping[str, str], ...]) -> Iterator[Any]:
    """Yield every non-null schema that a fixed format states at the end of a path.

    Parameters
    ----------
    root, node : dict
        The whole resource and the schema at the present position.
    steps : tuple of Mapping
        The steps that remain.

    Yields
    ------
    dict
        One schema at the end of the path.
    """
    while "$ref" in node:
        node = root["$defs"][node["$ref"].removeprefix("#/$defs/")]
    if "oneOf" in node or "anyOf" in node:
        for choice in (*node.get("oneOf", ()), *node.get("anyOf", ())):
            yield from _path_ends(root, choice, steps)
    elif not steps:
        if node.get("type") != "null":
            yield node
    elif steps[0]["kind"] == "each":
        if "items" in node:
            yield from _path_ends(root, node["items"], steps[1:])
    elif steps[0]["name"] in node.get("properties", {}):
        yield from _path_ends(root, node["properties"][steps[0]["name"]], steps[1:])


@pytest.mark.parametrize("name", sorted(FORMAT_BINDINGS))
def test_every_fixed_reference_path_ends_at_the_closed_reference_form(name: str) -> None:
    """A fixed format refuses each value at a reference position that the decoder refuses.

    Parameters
    ----------
    name : str
        The fixed format.
    """
    reference = {
        "digest": _SUBJECT,
        "byte_length": "1",
        "media_type": "application/json",
        "digest_basis": "jcs_content",
        "schema_id": "evidence_manifest_toolkit.signed_statement.v2",
    }
    refused: list[object] = [None, 1, "text", [], {}, {**reference, "more": "text"}]
    refused += [{**reference, field: value} for field in reference for value in (None, 1, "")]
    refused += [
        {key: value for key, value in reference.items() if key != field}
        for field in reference
        if field != "schema_id"
    ]
    refused += [{**reference, "digest": "sha256:" + text} for text in _NOT_A_DIGEST]
    refused += [{**reference, "byte_length": text} for text in (*_NOT_A_DECIMAL, "1" * 257)]
    refused.append({**reference, "digest_basis": "text"})
    for value in refused:
        with pytest.raises(InputRefused):
            decode_reference(value, subject=None, pointer="")
    selected = load_fixed_format(name, pointer="")
    validator = Draft202012Validator(selected.source_schema)
    for path in selected.reference_paths:
        ends = list(_path_ends(selected.source_schema, selected.definition, path.steps))
        assert ends
        for end in ends:
            assert validator.evolve(schema=end).is_valid(reference)
            assert not any(validator.evolve(schema=end).is_valid(value) for value in refused)


@pytest.mark.parametrize("present", (True, False), ids=("present", "missing"))
def test_only_a_missing_policy_has_no_declaration(fixture: _Fixture, present: bool) -> None:
    """A policy that was read has a declaration; a missing one is returned before the comparison.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    present : bool
        Whether the resolver supplies the policy.
    """
    budget = ReferenceBudget(fixture.limits)
    supplied = _FileResolver(fixture.population)
    schemas = validate_registry(
        fixture.registry, limits=fixture.limits, budget=budget, resolver=supplied
    )
    selection = acquire_policy_selection(
        _policy(),
        content_json=fixture.content,
        schema_id=_MANIFEST,
        trust=fixture.trust,
        envelopes=(),
        registry=fixture.registry,
        schemas=schemas,
        resolver=supplied if present else _FileResolver({}),
        budget=budget,
    )
    assert (selection.declaration is not None) is present


def test_a_reproduced_claim_without_a_record_reference_has_no_obligations(
    fixture: _Fixture,
) -> None:
    """Only a reproduced claim with a complete record reference asks for a signed record.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    value = json.loads(fixture.content)
    second = value["claims"][1]
    record = value["claims"][0]["source_refs"][0]
    validation = {
        "status": "independently_reproduced",
        "runner_id": "another-runner",
        "independent_of_producer": True,
    }
    second.update(origin="executed", evidence_maturity="validated")
    second["validation"] = {**validation, "record_ref": record}
    claims, failures = claim_inventory(value, subject=_SUBJECT, limits=fixture.limits)
    assert failures == ()
    needed = [
        (claim.claim_id, claim.validation_record)
        for claim in claim_obligations(claims, subject=_SUBJECT)
        if claim.validation_record_signature_required
    ]
    assert needed == [(second["claim_id"], BlobRef(**record))]
    for defect in ({}, {"record_ref": None}, {"record_ref": {"digest": record["digest"]}}):
        second["validation"] = {**validation, **defect}
        claims, failures = claim_inventory(value, subject=_SUBJECT, limits=fixture.limits)
        assert claims == ()
        assert {(reason.code, reason.claim_id) for reason in failures} == {
            ("invalid_claim", second["claim_id"])
        }
        report = verify(
            canonicalize_json(json.dumps(value).encode("utf-8"), limits=fixture.limits),
            schema_id=_MANIFEST,
            envelopes=(fixture.evidence,),
            registry=fixture.registry,
            resolver=_FileResolver(fixture.population),
            limits=fixture.limits,
            policy=_policy(),
            trust=fixture.trust,
        )
        codes = {reason.code for reason in report.reasons}
        assert "invalid_schema" in codes
        assert "signature_required" not in codes
