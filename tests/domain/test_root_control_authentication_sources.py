# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — root control envelopes that do not authenticate their snapshot

"""Leave a trust snapshot unauthenticated when its root control envelope does not hold.

Each case verifies the original manifest and evidence through the public ``verify`` with the
original trust snapshot's root control envelope replaced by a changed copy. A copy carrying
another signature does not verify for its message, and a copy declaring another content byte
length no longer matches its context; in both the evidence is untrusted and refused. A
root-signed successor snapshot that names an absent registry catalogue stops signed sealing
as unavailable, and an operational bootstrap whose root key is no curve point is outside the
required profile.
"""

import base64
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from tests.domain.test_bootstrap_declaration_sources import _bytes, _declaring, _operational
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_delegation_sources import _delegate, _seal_delegated
from tests.domain.test_signed_sealing_sources import (
    _MANIFEST,
    _RFC8032_TEST_2,
    _Fixture,
    _PublishedKey,
)
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import ReferenceUnavailable, VerificationReport, verify


def _replaced(fixture: _Fixture, case: str) -> VerificationReport:
    """Verify the original inputs with the snapshot's root control envelope changed.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        ``another-signature`` or ``another-byte-length``.

    Returns
    -------
    VerificationReport
        The complete report.
    """
    control: dict[str, Any] = json.loads(fixture.control("trust_snapshot"))
    if case == "another-signature":
        signature = base64.urlsafe_b64encode(b"\x01" * 64).rstrip(b"=").decode("ascii")
        changed = {**control, "signature": signature}
    else:
        changed = {**control, "statement": {**control["statement"], "content_byte_length": "1"}}
    others = tuple(
        envelope
        for envelope in fixture.trust.control_envelopes
        if json.loads(envelope)["statement"]["purpose"] != "trust_snapshot"
    )
    trust = dataclasses.replace(fixture.trust, control_envelopes=(*others, rfc8785.dumps(changed)))
    return verify(
        fixture.content,
        schema_id=_MANIFEST,
        envelopes=(fixture.evidence,),
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
        policy=_policy(),
        trust=trust,
    )


_SIGNATURE = (
    "invalid_signature",
    "/signature",
    "Detached control signature does not verify for its complete message.",
)
_LENGTH = (
    "scope_missing",
    "/statement/content_byte_length",
    "Root control statement does not match its independently selected context.",
)


@pytest.mark.parametrize(
    ("case", "expected"),
    (("another-signature", {_SIGNATURE}), ("another-byte-length", {_SIGNATURE, _LENGTH})),
)
def test_a_changed_root_control_envelope_leaves_the_snapshot_unauthenticated(
    fixture: _Fixture, case: str, expected: set[tuple[str, str, str]]
) -> None:
    """A root control envelope that does not hold leaves the evidence untrusted and refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The change to the envelope.
    expected : set of tuple
        Reasons the report must contain.
    """
    report = _replaced(fixture, case)
    assert (report.authenticity, report.common_eligibility) == ("untrusted", "refused")
    assert expected <= {(reason.code, reason.pointer, reason.detail) for reason in report.reasons}


def test_a_snapshot_naming_an_absent_catalogue_is_unavailable(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A root-signed snapshot whose registry catalogue cannot be resolved stops sealing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the new documents.
    """
    snapshot = json.loads(fixture.object_bytes(fixture.trust.current_snapshot_ref.digest))
    absent = {**snapshot["registry_ref"], "digest": "sha256:" + "5" * 64}
    delegation = _delegate(fixture, tmp_path, {"serial": "2"}, {"registry_ref": absent})
    with pytest.raises(ReferenceUnavailable):
        _seal_delegated(fixture, delegation, _PublishedKey(_RFC8032_TEST_2))


def test_a_bootstrap_root_key_that_is_no_curve_point_is_outside_the_profile(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """An operational bootstrap naming 32 bytes that are no Ed25519 point is not trusted.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the declaration file.
    """
    key = b"\xff" * 32
    declaration = _operational(
        fixture,
        root_public_key_base64url=base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii"),
        root_key_id="ed25519:" + hashlib.sha256(key).hexdigest(),
    )
    changed, trust, digest = _declaring(fixture, tmp_path, _bytes(declaration))
    report = verify(
        changed.content,
        schema_id=_MANIFEST,
        envelopes=(changed.evidence,),
        registry=changed.registry,
        resolver=_FileResolver(changed.population),
        limits=changed.limits,
        policy=_policy(),
        trust=trust,
    )
    assert (report.authenticity, report.common_eligibility) == ("untrusted", "refused")
    assert (
        "untrusted_root",
        None,
        "Selected bootstrap public key is outside the required profile.",
    ) in {
        (reason.code, reason.pointer, reason.detail)
        for reason in report.reasons
        if reason.subject_digest == digest
    }
