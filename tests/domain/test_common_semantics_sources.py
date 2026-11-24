# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — common semantics of non-object records and group certificates

"""Apply each common profile to the record it describes, through the public ``seal``.

A caller entry with the plain JSON profile admits a record of any JSON type, while one with
the claim-inventory profile refuses a record that is no object. A group certificate sealed
under the packaged schema must carry a canonical public key whose identity is its subject key
identity: a non-canonical key and a mismatched identity are each refused at their field,
and a different key with its own identity is admitted.
"""

import base64
import hashlib
import json
from typing import Any

import pytest
import rfc8785
from tests.domain.test_registry_configuration_sources import (
    _CUSTOM,
    _custom,
    _extended,
    _schema_ref,
)
from tests.domain.test_signed_sealing_sources import _Fixture, _statement
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import InputRefused, SchemaRegistry, seal

_CERTIFICATE = "evidence_manifest_toolkit.group_certificate.v1"
_ANY_JSON = json.dumps(
    {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "urn:fixture-tool:any"},
    sort_keys=True,
    separators=(",", ":"),
).encode("ascii")


def _registry(fixture: _Fixture, profile: str) -> SchemaRegistry:
    """Return the registry extended by a caller entry admitting any JSON under one profile.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    profile : str
        The common profile name.

    Returns
    -------
    SchemaRegistry
        The extended registry.
    """
    entry = _custom(
        fixture.registry,
        schema_bytes=_ANY_JSON,
        schema_ref=_schema_ref(_ANY_JSON),
        common_semantics_id="evidence_manifest_toolkit." + profile + ".v1",
    )
    return _extended(fixture.registry, entry)


def _seal(fixture: _Fixture, data: bytes, *, schema_id: str, registry: SchemaRegistry) -> bytes:
    """Seal one record, unsigned.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    data : bytes
        The record.
    schema_id : str
        The record's schema identifier.
    registry : SchemaRegistry
        The registry.

    Returns
    -------
    bytes
        The sealed canonical content.
    """
    result = seal(
        data,
        schema_id=schema_id,
        registry=registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
    )
    return result.canonical_content


@pytest.mark.parametrize("record", (b"[1]", b"3", b'"text"'), ids=("array", "number", "string"))
def test_the_plain_json_profile_admits_a_record_of_any_type(
    fixture: _Fixture, record: bytes
) -> None:
    """A record that is no object seals unchanged under the plain JSON profile.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    record : bytes
        The record.
    """
    registry = _registry(fixture, "common_json")
    assert _seal(fixture, record, schema_id=_CUSTOM, registry=registry) == record


@pytest.mark.parametrize("record", (b"[1]", b"3", b'"text"'), ids=("array", "number", "string"))
def test_the_claim_inventory_profile_refuses_a_record_that_is_no_object(
    fixture: _Fixture, record: bytes
) -> None:
    """The claim-inventory profile refuses a record that is no object, at its root.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    record : bytes
        The record.
    """
    registry = _registry(fixture, "claim_inventory_common")
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, record, schema_id=_CUSTOM, registry=registry)
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (
        "invalid_schema",
        "",
        "Common profile requires an object.",
    )


def _certificate(fixture: _Fixture) -> dict[str, Any]:
    """Return the original group certificate that the original evidence names.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.

    Returns
    -------
    dict
        The certificate.
    """
    digest = _statement(fixture.evidence)["group_certificate_digest"]
    certificate: dict[str, Any] = json.loads(fixture.object_bytes(digest))
    return certificate


def _encoded(data: bytes) -> str:
    """Return unpadded Base64URL text.

    Parameters
    ----------
    data : bytes
        The bytes.

    Returns
    -------
    str
        Their encoding.
    """
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_the_original_and_a_rekeyed_certificate_seal(fixture: _Fixture) -> None:
    """The original certificate, and one with another key under that key's identity, seal.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    original = rfc8785.dumps(_certificate(fixture))
    key = bytes(range(32))
    rekeyed = rfc8785.dumps(
        {
            **_certificate(fixture),
            "public_key_base64url": _encoded(key),
            "subject_key_id": "ed25519:" + hashlib.sha256(key).hexdigest(),
        }
    )
    for data in (original, rekeyed):
        assert _seal(fixture, data, schema_id=_CERTIFICATE, registry=fixture.registry) == data


@pytest.mark.parametrize(
    ("changes", "pointer", "detail"),
    (
        (
            {"public_key_base64url": "A" * 42 + "B"},
            "/public_key_base64url",
            "Certificate public key encoding is invalid.",
        ),
        (
            {"subject_key_id": "ed25519:" + "0" * 64},
            "/subject_key_id",
            "Certificate key identity does not match its public bytes.",
        ),
    ),
    ids=("public-key-not-canonical", "identity-of-another-key"),
)
def test_a_certificate_whose_key_does_not_hold_is_refused(
    fixture: _Fixture, changes: dict[str, str], pointer: str, detail: str
) -> None:
    """A non-canonical public key, or an identity that is not the key's, is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    changes : dict
        Changes to the original certificate.
    pointer : str
        Expected position.
    detail : str
        Expected fixed detail.
    """
    data = rfc8785.dumps({**_certificate(fixture), **changes})
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, data, schema_id=_CERTIFICATE, registry=fixture.registry)
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == ("invalid_delegation", pointer, detail)
