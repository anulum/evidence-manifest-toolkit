# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — a root-signed successor trust snapshot and its history

"""Use a root-signed successor of the original trust snapshot, and refuse a history that does not hold.

Each case issues a re-issued group certificate and a current trust snapshot that lists it,
both signed by the RFC 8032 test 1 root, and adds the original root control envelopes. A
successor whose predecessor is the original snapshot supports signed sealing, and the sealed
evidence verifies as trusted, while the original evidence, which names the predecessor, is no
longer authorised by the current snapshot. Sealing refuses a successor that repeats its
predecessor's sequence, is issued before it, names it under another schema or names an absent
one, and a history whose predecessor carries no root signature. An evaluation point before
the original snapshot's issue is outside its window.
"""

import dataclasses
from pathlib import Path
from typing import Any

import pytest
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_delegation_sources import (
    _delegate,
    _Delegation,
    _seal_delegated,
)
from tests.domain.test_signed_sealing_sources import (
    _CERTIFICATE,
    _MANIFEST,
    _RFC8032_TEST_2,
    _Fixture,
    _PublishedKey,
)
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    InputRefused,
    ReferenceUnavailable,
    Utc,
    VerificationReport,
    verify,
)


def _predecessor(fixture: _Fixture, **changes: str) -> dict[str, str]:
    """Return a reference to the original current snapshot, with field changes.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    **changes : str
        Changed reference fields.

    Returns
    -------
    dict
        The reference.
    """
    original = fixture.trust.current_snapshot_ref
    reference = {
        "digest": original.digest,
        "byte_length": original.byte_length,
        "media_type": original.media_type,
        "digest_basis": original.digest_basis,
        "schema_id": str(original.schema_id),
    }
    return {**reference, **changes}


def _successor(
    fixture: _Fixture,
    tmp_path: Path,
    changes: dict[str, Any],
    *,
    original_controls: bool = True,
) -> _Delegation:
    """Issue a successor snapshot of the original one, root-signed, listing a new certificate.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the new documents.
    changes : dict
        Fields of the successor that differ from the original snapshot.
    original_controls : bool
        Whether the original root control envelopes join the trust selection.

    Returns
    -------
    _Delegation
        The delegation.
    """
    delegation = _delegate(fixture, tmp_path, {"serial": "2"}, changes)
    if not original_controls:
        return delegation
    envelopes = delegation.trust.control_envelopes + tuple(fixture.trust.control_envelopes)
    trust = dataclasses.replace(delegation.trust, control_envelopes=envelopes)
    return dataclasses.replace(delegation, trust=trust)


def _verify(fixture: _Fixture, delegation: _Delegation, envelope: bytes) -> VerificationReport:
    """Verify the original manifest with one envelope under the delegation's selection.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    delegation : _Delegation
        The trust selection and population.
    envelope : bytes
        The evidence envelope.

    Returns
    -------
    VerificationReport
        The complete report.
    """
    return verify(
        fixture.content,
        schema_id=_MANIFEST,
        envelopes=(envelope,),
        registry=fixture.registry,
        resolver=_FileResolver(delegation.population),
        limits=fixture.limits,
        policy=_policy(),
        trust=delegation.trust,
    )


def test_a_root_signed_successor_supports_trusted_evidence(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """Evidence sealed under the successor verifies, and the predecessor's evidence does not.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the new documents.
    """
    changes = {
        "sequence": "2",
        "previous_snapshot_ref": _predecessor(fixture),
        "issued_at": "2026-10-03T06:00:00Z",
    }
    delegation = _successor(fixture, tmp_path, changes)
    envelope = _seal_delegated(fixture, delegation, _PublishedKey(_RFC8032_TEST_2))
    assert envelope is not None
    report = _verify(fixture, delegation, envelope)
    assert (report.authenticity, report.common_eligibility) == ("trusted", "eligible")
    original = _verify(fixture, delegation, fixture.evidence)
    assert (original.authenticity, original.common_eligibility) == ("untrusted", "refused")
    assert ("invalid_delegation", "/statement/trust_snapshot_digest") in {
        (reason.code, reason.pointer) for reason in original.reasons
    }


@pytest.mark.parametrize(
    ("changes", "code", "pointer", "detail"),
    (
        (
            {"sequence": "1", "issued_at": "2026-10-03T06:00:00Z"},
            "snapshot_rollback",
            "/sequence",
            "Snapshot sequence does not strictly exceed its predecessor.",
        ),
        (
            {"sequence": "2", "issued_at": "2026-10-02T06:00:00Z"},
            "invalid_schema",
            "/issued_at",
            "Snapshot issuance precedes its predecessor.",
        ),
    ),
    ids=("same-sequence", "issued-before-its-predecessor"),
)
def test_a_successor_out_of_order_with_its_predecessor_is_refused(
    fixture: _Fixture,
    tmp_path: Path,
    changes: dict[str, str],
    code: str,
    pointer: str,
    detail: str,
) -> None:
    """Sealing refuses a successor that does not follow its predecessor in sequence and time.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the new documents.
    changes : dict
        The successor's sequence and issue time.
    code : str
        Expected reason code.
    pointer : str
        Expected position.
    detail : str
        Expected fixed detail.
    """
    delegation = _successor(
        fixture, tmp_path, {**changes, "previous_snapshot_ref": _predecessor(fixture)}
    )
    with pytest.raises(InputRefused) as refused:
        _seal_delegated(fixture, delegation, _PublishedKey(_RFC8032_TEST_2))
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (code, pointer, detail)


def test_a_predecessor_named_under_another_schema_is_refused(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A predecessor reference declaring the certificate schema conflicts with its context.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the new documents.
    """
    changes = {
        "sequence": "2",
        "previous_snapshot_ref": _predecessor(fixture, schema_id=_CERTIFICATE),
        "issued_at": "2026-10-03T06:00:00Z",
    }
    delegation = _successor(fixture, tmp_path, changes)
    with pytest.raises(InputRefused) as refused:
        _seal_delegated(fixture, delegation, _PublishedKey(_RFC8032_TEST_2))
    reason = refused.value.reason
    assert (reason.code, reason.pointer) == ("invalid_schema", "/previous_snapshot_ref")


def test_an_absent_predecessor_is_unavailable(fixture: _Fixture, tmp_path: Path) -> None:
    """A predecessor that cannot be resolved stops sealing as unavailable.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the new documents.
    """
    changes = {
        "sequence": "2",
        "previous_snapshot_ref": _predecessor(fixture, digest="sha256:" + "3" * 64),
        "issued_at": "2026-10-03T06:00:00Z",
    }
    delegation = _successor(fixture, tmp_path, changes)
    with pytest.raises(ReferenceUnavailable):
        _seal_delegated(fixture, delegation, _PublishedKey(_RFC8032_TEST_2))


def test_a_predecessor_without_its_root_signature_is_refused(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A history whose predecessor carries no root control envelope is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the new documents.
    """
    changes = {
        "sequence": "2",
        "previous_snapshot_ref": _predecessor(fixture),
        "issued_at": "2026-10-03T06:00:00Z",
    }
    delegation = _successor(fixture, tmp_path, changes, original_controls=False)
    with pytest.raises(InputRefused) as refused:
        _seal_delegated(fixture, delegation, _PublishedKey(_RFC8032_TEST_2))
    reason = refused.value.reason
    assert (reason.code, reason.detail) == (
        "signature_required",
        "Required detached root control signature is missing.",
    )


def test_an_evaluation_before_the_snapshot_issue_is_outside_its_window(
    fixture: _Fixture,
) -> None:
    """Evaluating the original evidence before the snapshot was issued is outside its window.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    trust = dataclasses.replace(fixture.trust, evaluation_time=Utc("2026-10-02T12:00:00Z"))
    report = verify(
        fixture.content,
        schema_id=_MANIFEST,
        envelopes=(fixture.evidence,),
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
        policy=_policy(),
        trust=trust,
    )
    assert report.authenticity == "untrusted"
    assert (
        "snapshot_expired",
        "/issued_at",
        "Selected snapshot does not cover the explicit evaluation point.",
    ) in {(reason.code, reason.pointer, reason.detail) for reason in report.reasons}
