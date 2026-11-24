# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — a manifest's claim-inventory payload

"""Bind a manifest to a claim-inventory payload, and refuse a payload that differs or is malformed.

A caller registry entry with claim-inventory semantics describes the payload, and the
original manifest's payload reference names a payload document under it. Seal admits a
payload that echoes the manifest's claims exactly and refuses one that differs or holds
none. Verify reports a payload whose own claims are malformed at their positions in the
payload, with the claim identity where there is one.
"""

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_registry_configuration_sources import (
    _custom,
    _extended,
    _schema,
    _schema_ref,
)
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import InputRefused, SchemaRegistry, seal, verify

_PAYLOAD = "fixture_tool.claims_payload.v1"


def _registry(fixture: _Fixture) -> SchemaRegistry:
    """Return the registry extended by a claim-inventory payload entry.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.

    Returns
    -------
    SchemaRegistry
        The extended registry.
    """
    data = _schema("urn:fixture-tool:claims-payload")
    entry = _custom(
        fixture.registry,
        schema_id=_PAYLOAD,
        schema_bytes=data,
        schema_ref=_schema_ref(data),
        common_semantics_id="evidence_manifest_toolkit.claim_inventory_common.v1",
    )
    return _extended(fixture.registry, entry)


def _bound(
    fixture: _Fixture, tmp_path: Path, payload: dict[str, Any]
) -> tuple[bytes, dict[str, Path], str]:
    """Return the manifest naming a stored payload, the population and the payload digest.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the payload file.
    payload : dict
        The payload document.

    Returns
    -------
    tuple
        The manifest bytes, the resolver population and the payload's digest.
    """
    body = rfc8785.dumps(payload)
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    path = tmp_path / digest.removeprefix("sha256:")
    path.write_bytes(body)
    manifest = copy.deepcopy(json.loads(fixture.content))
    manifest["payload_ref"] = {
        "digest": digest,
        "byte_length": str(len(body)),
        "media_type": "application/json",
        "digest_basis": "jcs_content",
        "schema_id": _PAYLOAD,
    }
    data: bytes = rfc8785.dumps(manifest)
    return data, {**fixture.population, digest + "|jcs_content": path}, digest


def _claims(fixture: _Fixture) -> list[dict[str, Any]]:
    """Return the original manifest's claims.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.

    Returns
    -------
    list of dict
        The claims.
    """
    claims: list[dict[str, Any]] = json.loads(fixture.content)["claims"]
    return claims


def _seal(fixture: _Fixture, data: bytes, population: dict[str, Path]) -> bytes:
    """Seal the manifest, unsigned, under the extended registry.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    data : bytes
        The manifest.
    population : dict
        The resolver population.

    Returns
    -------
    bytes
        The sealed canonical content.
    """
    result = seal(
        data,
        schema_id=_MANIFEST,
        registry=_registry(fixture),
        resolver=_FileResolver(population),
        limits=fixture.limits,
    )
    return result.canonical_content


def test_a_payload_echoing_the_manifest_claims_seals(fixture: _Fixture, tmp_path: Path) -> None:
    """A payload whose claims equal the manifest's, in order, seals the manifest unchanged.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the payload file.
    """
    data, population, _ = _bound(fixture, tmp_path, {"claims": _claims(fixture)})
    assert _seal(fixture, data, population) == data


@pytest.mark.parametrize(
    ("payload", "detail"),
    (
        ("differs", "Whole ordered payload claim inventory differs."),
        ("absent", "Native payload claim inventory is missing."),
    ),
)
def test_a_payload_that_does_not_echo_the_claims_is_refused(
    fixture: _Fixture, tmp_path: Path, payload: str, detail: str
) -> None:
    """Seal refuses a payload whose claims differ from the manifest's, or that holds none.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the payload file.
    payload : str
        The payload case.
    detail : str
        Expected fixed detail.
    """
    claims = _claims(fixture)
    value: dict[str, Any] = (
        {"claims": [{**claims[0], "statement": "Another statement."}, *claims[1:]]}
        if payload == "differs"
        else {"other": 1}
    )
    data, population, _ = _bound(fixture, tmp_path, value)
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, data, population)
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == ("invalid_claim", "/payload_ref", detail)


def _malformed(fixture: _Fixture, case: str) -> dict[str, Any]:
    """Return a payload whose own claim inventory is malformed in one way.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The malformation.

    Returns
    -------
    dict
        The payload.
    """
    claims = copy.deepcopy(_claims(fixture))
    if case == "claims-absent":
        return {"other": 1}
    if case == "claims-not-a-list":
        return {"claims": {}}
    if case == "claims-empty":
        return {"claims": []}
    if case == "claim-without-statement":
        del claims[0]["statement"]
        return {"claims": claims}
    return {"claims": ["not a claim", *claims[1:]]}


@pytest.mark.parametrize(
    ("case", "pointer", "claim_id"),
    (
        ("claims-absent", "/claims", None),
        ("claims-not-a-list", "/claims", None),
        ("claims-empty", "/claims", None),
        ("claim-without-statement", "/claims/0", "common8-author-input"),
        ("claim-not-an-object", "/claims/0", None),
    ),
)
def test_a_malformed_payload_inventory_is_reported_on_the_payload(
    fixture: _Fixture, tmp_path: Path, case: str, pointer: str, claim_id: str | None
) -> None:
    """Verify reports a payload's malformed claims on the payload, at their position.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the payload file.
    case : str
        The malformation.
    pointer : str
        Expected position in the payload.
    claim_id : str or None
        Expected claim identity, where the malformed claim names one.
    """
    data, population, digest = _bound(fixture, tmp_path, _malformed(fixture, case))
    report = verify(
        data,
        schema_id=_MANIFEST,
        envelopes=(),
        registry=_registry(fixture),
        resolver=_FileResolver(population),
        limits=fixture.limits,
        policy=_policy(),
        trust=fixture.trust,
    )
    assert report.structure == "invalid"
    on_payload = {
        (reason.code, reason.pointer, reason.claim_id)
        for reason in report.reasons
        if reason.subject_digest == digest
    }
    assert on_payload == {("invalid_claim", pointer, claim_id)}
