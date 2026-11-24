# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — delegation checks of signed construction

"""Refuse signed construction for each certificate the current root delegation does not support.

Every delegation here is genuinely root-signed with the published RFC 8032 test 1 key
that holds the fixture's bootstrap root, so each refusal comes from the group
certificate's own content and not from a missing or forged signature. The certificates
and snapshots are signed directly, as a root that signed a malformed certificate would,
so that the seal operation's own defence-in-depth checks are reached even where content
validation at issuance would already have refused the certificate.
"""

import base64
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from tests.domain.test_signed_sealing_sources import (
    _CERTIFICATE,
    _MANIFEST,
    _RFC8032_TEST_1,
    _RFC8032_TEST_2,
    _SNAPSHOT,
    _UNAVAILABLE,
    _digest,
    _fields,
    _Fixture,
    _PublishedKey,
    _seal,
    _statement,
)
from tests.domain.test_signed_sealing_sources import fixture as fixture

from evidence_manifest_toolkit import (
    BlobRef,
    InputRefused,
    Reason,
    ReferenceUnavailable,
    TrustContext,
)
from evidence_manifest_toolkit._registry import common_schema
from evidence_manifest_toolkit._statements import scope_digest, statement_message

_DETAIL = "Requested statement is outside the independently selected current authority."


def _canonical(value: dict[str, Any]) -> bytes:
    """Return the JCS bytes of a control document.

    Parameters
    ----------
    value : dict
        Entire control document.

    Returns
    -------
    bytes
        Its canonical bytes.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _root_envelope(fixture: _Fixture, data: bytes, purpose: str, schema_id: str) -> bytes:
    """Sign one root control statement for whole content with the bootstrap root key.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, whose root envelope of the purpose supplies the fields.
    data : bytes
        Entire control document.
    purpose : str
        ``group_certificate`` or ``trust_snapshot``.
    schema_id : str
        The document's schema.

    Returns
    -------
    bytes
        The canonical detached two-field envelope.
    """
    statement: dict[str, Any] = _fields(fixture.control(purpose))
    statement.update(
        content_schema_id=schema_id,
        content_digest=_digest(data),
        content_byte_length=str(len(data)),
    )
    statement["scope_digest"] = scope_digest(statement)
    signature = _PublishedKey(_RFC8032_TEST_1).sign(statement_message(statement))
    return rfc8785.dumps(
        {
            "statement": statement,
            "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
        }
    )


@dataclasses.dataclass(frozen=True)
class _Delegation:
    """Hold one root-signed delegation and the inputs that select it.

    Attributes
    ----------
    population : dict
        The original population with the delegation's documents added.
    trust : TrustContext
        Trust selection of the delegation's snapshot and control envelopes.
    certificate : str
        The group certificate's digest.
    snapshot : str
        The current snapshot's digest.
    """

    population: dict[str, Path]
    trust: TrustContext
    certificate: str
    snapshot: str


def _store(population: dict[str, Path], directory: Path, data: bytes) -> str:
    """Write one control document and register it under both of its digest bases.

    Parameters
    ----------
    population : dict
        Resolver population to extend.
    directory : Path
        Owned directory for the document.
    data : bytes
        Entire control document.

    Returns
    -------
    str
        Its digest.
    """
    digest = _digest(data)
    path = directory / digest.removeprefix("sha256:")
    path.write_bytes(data)
    population[digest + "|jcs_content"] = path
    population[digest + "|raw_bytes"] = path
    return digest


def _delegate(
    fixture: _Fixture,
    directory: Path,
    certificate_changes: dict[str, Any],
    snapshot_changes: dict[str, Any] | None = None,
) -> _Delegation:
    """Issue a changed group certificate and a current snapshot that lists it.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    directory : Path
        Owned directory for the new documents.
    certificate_changes : dict
        Fields replaced in the original certificate.
    snapshot_changes : dict or None
        Fields replaced in the original snapshot.

    Returns
    -------
    _Delegation
        The root-signed delegation.
    """
    population = dict(fixture.population)
    original = _statement(fixture.control("group_certificate"))["content_digest"]
    certificate = {**json.loads(fixture.object_bytes(original)), **certificate_changes}
    certificate_bytes = _canonical(certificate)
    certificate_digest = _store(population, directory, certificate_bytes)
    snapshot_digest = fixture.trust.current_snapshot_ref.digest
    snapshot = {
        **json.loads(fixture.object_bytes(snapshot_digest)),
        "group_certificate_refs": [
            {
                "digest": certificate_digest,
                "byte_length": str(len(certificate_bytes)),
                "media_type": "application/json",
                "digest_basis": "jcs_content",
                "schema_id": _CERTIFICATE,
            }
        ],
        **(snapshot_changes or {}),
    }
    snapshot_bytes = _canonical(snapshot)
    current = _store(population, directory, snapshot_bytes)
    trust = dataclasses.replace(
        fixture.trust,
        current_snapshot_ref=BlobRef(
            current, str(len(snapshot_bytes)), "application/json", "jcs_content", _SNAPSHOT
        ),
        control_envelopes=(
            _root_envelope(fixture, certificate_bytes, "group_certificate", _CERTIFICATE),
            _root_envelope(fixture, snapshot_bytes, "trust_snapshot", _SNAPSHOT),
        ),
    )
    return _Delegation(population, trust, certificate_digest, current)


def _seal_delegated(
    fixture: _Fixture, delegation: _Delegation, signer: object, **changes: Any
) -> bytes | None:
    """Seal the original manifest under one delegation.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    delegation : _Delegation
        The root-signed delegation to name.
    signer : object
        Caller adapter.
    **changes : Any
        Further statement field changes.

    Returns
    -------
    bytes or None
        The sealed envelope.
    """
    fields = _fields(
        fixture.evidence,
        group_certificate_digest=delegation.certificate,
        trust_snapshot_digest=delegation.snapshot,
        **changes,
    )
    return _seal(
        fixture,
        fixture.content,
        _MANIFEST,
        fields,
        signer,
        trust=delegation.trust,
        population=delegation.population,
    )


def test_direct_root_envelopes_equal_the_original_controls(fixture: _Fixture) -> None:
    """The direct root signing used here reproduces both original root control envelopes.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    for purpose, schema_id in (("group_certificate", _CERTIFICATE), ("trust_snapshot", _SNAPSHOT)):
        original = fixture.control(purpose)
        data = fixture.object_bytes(_statement(original)["content_digest"])
        assert _root_envelope(fixture, data, purpose, schema_id) == original


def test_a_reissued_certificate_supports_signed_construction(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A newly issued and listed certificate of the same key delegates a verified signature.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Owned directory for the new control documents.
    """
    delegation = _delegate(fixture, tmp_path, {"serial": "2"})
    signer = _PublishedKey(_RFC8032_TEST_2)
    envelope = _seal_delegated(fixture, delegation, signer)
    assert envelope is not None and signer.calls == 1
    statement = _statement(envelope)
    assert statement["group_certificate_digest"] == delegation.certificate
    assert statement["trust_snapshot_digest"] == delegation.snapshot
    assert statement["content_digest"] == _digest(fixture.content)


_BAD_POINT = bytes([0xFF] * 32)
_BAD_POINT_ID = "ed25519:" + hashlib.sha256(_BAD_POINT).hexdigest()


@pytest.mark.parametrize(
    ("certificate_changes", "statement_changes", "pointer"),
    (
        ({"allowed_purposes": ["deployment"]}, {}, "/purpose"),
        ({"permitted_tool_segments": ["another_tool"]}, {}, "/permitted_tool_segments"),
        ({"not_after": "2026-10-02T00:00:00Z"}, {}, "/not_after"),
        ({"not_before": "2026-10-04T00:00:00Z"}, {}, "/not_after"),
        ({"public_key_base64url": "A" * 42 + "B"}, {}, "/public_key_base64url"),
        (
            {
                "public_key_base64url": base64.urlsafe_b64encode(
                    _PublishedKey(_RFC8032_TEST_1).public_key
                )
                .rstrip(b"=")
                .decode()
            },
            {},
            "/public_key_base64url",
        ),
        (
            {
                "public_key_base64url": base64.urlsafe_b64encode(_BAD_POINT).rstrip(b"=").decode(),
                "subject_key_id": _BAD_POINT_ID,
            },
            {"signer_key_id": _BAD_POINT_ID},
            "/public_key_base64url",
        ),
    ),
    ids=(
        "purpose-not-allowed",
        "tool-segment-not-permitted",
        "expired",
        "not-yet-valid",
        "non-canonical-key-encoding",
        "key-of-another-identity",
        "key-not-a-curve-point",
    ),
)
def test_root_signed_certificate_outside_the_request_is_refused(
    fixture: _Fixture,
    tmp_path: Path,
    certificate_changes: dict[str, Any],
    statement_changes: dict[str, Any],
    pointer: str,
) -> None:
    """A delegation whose certificate does not support the request is refused before signing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Owned directory for the new control documents.
    certificate_changes : dict
        The certificate content the root signed.
    statement_changes : dict
        Matching statement field changes.
    pointer : str
        The refused certificate field.

    Notes
    -----
    ``key-of-another-identity`` publishes the root's own RFC 8032 test 1 public key under
    the group subject identity, so the key bytes and the identity disagree.
    """
    signer = _PublishedKey(_RFC8032_TEST_2)
    delegation = _delegate(fixture, tmp_path, certificate_changes)
    with pytest.raises(InputRefused) as refused:
        _seal_delegated(fixture, delegation, signer, **statement_changes)
    assert refused.value.reason == Reason(
        "invalid_delegation", _digest(fixture.content), None, pointer, _DETAIL
    )
    assert signer.calls == 0


def test_a_certificate_the_snapshot_does_not_list_is_refused(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A root-signed certificate outside the current snapshot delegates nothing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Owned directory for the new certificate.
    """
    population = dict(fixture.population)
    original = _statement(fixture.control("group_certificate"))["content_digest"]
    certificate = _canonical({**json.loads(fixture.object_bytes(original)), "serial": "2"})
    digest = _store(population, tmp_path, certificate)
    trust = dataclasses.replace(
        fixture.trust,
        control_envelopes=(
            *fixture.trust.control_envelopes,
            _root_envelope(fixture, certificate, "group_certificate", _CERTIFICATE),
        ),
    )
    signer = _PublishedKey(_RFC8032_TEST_2)
    with pytest.raises(InputRefused) as refused:
        _seal(
            fixture,
            fixture.content,
            _MANIFEST,
            _fields(fixture.evidence, group_certificate_digest=digest),
            signer,
            trust=trust,
            population=population,
        )
    assert refused.value.reason == Reason(
        "invalid_delegation",
        _digest(fixture.content),
        None,
        "/group_certificate_digest",
        _DETAIL,
    )
    assert signer.calls == 0


def test_a_listed_certificate_without_its_root_signature_is_refused(fixture: _Fixture) -> None:
    """The current certificate needs its detached root control signature.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    certificate = fixture.control("group_certificate")
    trust = dataclasses.replace(
        fixture.trust,
        control_envelopes=tuple(
            raw for raw in fixture.trust.control_envelopes if raw != certificate
        ),
    )
    signer = _PublishedKey(_RFC8032_TEST_2)
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, fixture.content, _MANIFEST, _fields(fixture.evidence), signer, trust=trust)
    assert refused.value.reason == Reason(
        "signature_required",
        _statement(certificate)["content_digest"],
        None,
        None,
        "Required detached root control signature is missing.",
    )
    assert signer.calls == 0


def test_a_revoked_group_key_is_refused(fixture: _Fixture, tmp_path: Path) -> None:
    """A current snapshot that retains a revocation of the group key stops signing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Owned directory for the new control documents.
    """
    group_key = _statement(fixture.evidence)["signer_key_id"]
    delegation = _delegate(
        fixture,
        tmp_path,
        {"serial": "2"},
        {
            "revocations": [
                {
                    "key_id": group_key,
                    "reason": "retirement",
                    "reported_at": "2026-10-02T00:00:00Z",
                    "compromise_window": "unknown",
                }
            ]
        },
    )
    signer = _PublishedKey(_RFC8032_TEST_2)
    with pytest.raises(InputRefused) as refused:
        _seal_delegated(fixture, delegation, signer)
    assert refused.value.reason == Reason(
        "key_revoked",
        delegation.snapshot,
        None,
        "/revocations/0",
        "Selected key has a retained revocation.",
    )
    assert signer.calls == 0


def test_a_certificate_issued_under_another_root_is_refused(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A root-signed certificate that names another issuing root is not trusted.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Owned directory for the new control documents.
    """
    other_root = _statement(fixture.evidence)["signer_key_id"]
    delegation = _delegate(fixture, tmp_path, {"issuer_root_key_id": other_root})
    signer = _PublishedKey(_RFC8032_TEST_2)
    with pytest.raises(InputRefused) as refused:
        _seal_delegated(fixture, delegation, signer)
    assert refused.value.reason == Reason(
        "untrusted_root",
        delegation.certificate,
        None,
        "/issuer_root_key_id",
        "Control issuer does not match the independently pinned root.",
    )
    assert signer.calls == 0


@pytest.mark.parametrize("document", ("bootstrap-policy", "listed-certificate"))
def test_an_unreadable_trust_document_is_unavailable(fixture: _Fixture, document: str) -> None:
    """Signing needs every document of the current trust selection to be readable.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    document : str
        The trust document the resolver cannot supply.
    """
    digest = (
        fixture.trust.bootstrap_policy_ref.digest
        if document == "bootstrap-policy"
        else _statement(fixture.control("group_certificate"))["content_digest"]
    )
    population = {
        key: path for key, path in fixture.population.items() if not key.startswith(digest + "|")
    }
    assert len(population) < len(fixture.population)
    signer = _PublishedKey(_RFC8032_TEST_2)
    with pytest.raises(ReferenceUnavailable) as unavailable:
        _seal(
            fixture,
            fixture.content,
            _MANIFEST,
            _fields(fixture.evidence),
            signer,
            population=population,
        )
    assert unavailable.value.reason == _UNAVAILABLE
    assert signer.calls == 0


def test_the_packaged_signed_statement_schema_is_an_object_schema(fixture: _Fixture) -> None:
    """The packaged common statement schema that every signing request is checked against is an object.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, for the operation limits.
    """
    schema = common_schema("signed_statement", limits=fixture.limits)
    assert isinstance(schema, dict)
    assert {"signature_context", "purpose", "signer_key_id"} <= set(schema["properties"])
