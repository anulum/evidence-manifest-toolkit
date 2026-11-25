# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — validity intervals of sealed control documents

"""Refuse a control document whose validity interval or revocation time is out of order.

Each case seals a changed copy of an original control document through the public ``seal``
under its packaged schema. A group certificate or trust snapshot whose validity interval does
not increase is refused at its end, and a snapshot revocation reported after the snapshot's
issue is refused at its time; the original snapshot, and one revoking a key before its issue,
seal unchanged.
"""

import json
from typing import Any

import pytest
import rfc8785
from tests.domain.test_signed_sealing_sources import _Fixture, _statement
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import InputRefused, seal

_CERTIFICATE = "evidence_manifest_toolkit.group_certificate.v1"
_SNAPSHOT = "evidence_manifest_toolkit.trust_snapshot.v1"


def _seal(fixture: _Fixture, value: dict[str, Any], schema_id: str) -> bytes:
    """Seal one control document, unsigned, and return its canonical content.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    value : dict
        The document.
    schema_id : str
        Its packaged schema identifier.

    Returns
    -------
    bytes
        The sealed canonical content.
    """
    result = seal(
        rfc8785.dumps(value),
        schema_id=schema_id,
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
    )
    return result.canonical_content


def _certificate(fixture: _Fixture) -> dict[str, Any]:
    """Return the original group certificate the original evidence names.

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


def _snapshot(fixture: _Fixture) -> dict[str, Any]:
    """Return the original current trust snapshot.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.

    Returns
    -------
    dict
        The snapshot.
    """
    snapshot: dict[str, Any] = json.loads(
        fixture.object_bytes(fixture.trust.current_snapshot_ref.digest)
    )
    return snapshot


def _revocation(reported_at: str) -> dict[str, str]:
    """Return a retirement revocation of an unrelated key reported at the given time.

    Parameters
    ----------
    reported_at : str
        The report time.

    Returns
    -------
    dict
        The revocation.
    """
    return {
        "key_id": "ed25519:" + "1" * 64,
        "reason": "retirement",
        "reported_at": reported_at,
        "compromise_window": "unknown",
    }


@pytest.mark.parametrize("case", ("equal", "reversed"))
def test_a_certificate_whose_validity_does_not_increase_is_refused(
    fixture: _Fixture, case: str
) -> None:
    """A certificate valid for an empty or reversed interval is refused at its end.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The interval.
    """
    certificate = _certificate(fixture)
    start, end = certificate["not_before"], certificate["not_after"]
    changed = (
        {**certificate, "not_after": start}
        if case == "equal"
        else {**certificate, "not_before": end, "not_after": start}
    )
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, changed, _CERTIFICATE)
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (
        "invalid_schema",
        "/not_after",
        "Certificate validity interval is not increasing.",
    )


def test_a_snapshot_whose_validity_does_not_increase_is_refused(fixture: _Fixture) -> None:
    """A trust snapshot that expires when it is issued is refused at its expiry.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    snapshot = _snapshot(fixture)
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, {**snapshot, "expires_at": snapshot["issued_at"]}, _SNAPSHOT)
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (
        "invalid_schema",
        "/expires_at",
        "Snapshot validity interval is not increasing.",
    )


def test_a_revocation_reported_after_issue_is_refused(fixture: _Fixture) -> None:
    """A snapshot revocation reported after the snapshot was issued is refused at its time.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    snapshot = {**_snapshot(fixture), "revocations": [_revocation("2099-01-01T00:00:00Z")]}
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, snapshot, _SNAPSHOT)
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (
        "invalid_schema",
        "/revocations/0/reported_at",
        "Revocation is reported after snapshot issuance.",
    )


def test_the_original_snapshot_and_an_earlier_revocation_seal(fixture: _Fixture) -> None:
    """The original snapshot, and one revoking a key the day before its issue, seal unchanged.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    original = _snapshot(fixture)
    revoked = {**original, "revocations": [_revocation("2026-10-02T00:00:00Z")]}
    for value in (original, revoked):
        assert _seal(fixture, value, _SNAPSHOT) == rfc8785.dumps(value)
