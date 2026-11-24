# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — detached envelope statements and signatures

"""Refuse a detached envelope whose statement or signature encoding is malformed.

Each case verifies the original manifest through the public ``verify`` with the original
evidence envelope changed in one field. A statement that is no statement object, a claimed
signing time with impossible calendar fields and a signature that is not a canonical encoding
of 64 bytes are each refused at their position before any signature is checked.
"""

import base64
import json
from typing import Any

import pytest
import rfc8785
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import InputRefused, verify


def _changed(fixture: _Fixture, case: str) -> dict[str, Any]:
    """Return the original evidence envelope with one field changed.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The change.

    Returns
    -------
    dict
        The envelope.
    """
    envelope: dict[str, Any] = json.loads(fixture.evidence)
    if case == "statement-empty":
        return {**envelope, "statement": {}}
    if case == "statement-a-list":
        return {**envelope, "statement": []}
    if case == "signed-at-february-30":
        statement = {**envelope["statement"], "claimed_signed_at": "2026-02-30T00:00:00Z"}
        return {**envelope, "statement": statement}
    if case == "signature-63-bytes":
        encoded = base64.urlsafe_b64encode(b"\x00" * 63).rstrip(b"=").decode("ascii")
        return {**envelope, "signature": encoded}
    if case == "signature-a-number":
        return {**envelope, "signature": 5}
    return {**envelope, "signature": "A" * 85 + "B"}


@pytest.mark.parametrize(
    ("case", "code", "pointer", "detail"),
    (
        ("statement-empty", "invalid_schema", "/statement", "Native statement shape is invalid."),
        ("statement-a-list", "invalid_schema", "/statement", "Native statement shape is invalid."),
        (
            "signed-at-february-30",
            "invalid_schema",
            "/statement/claimed_signed_at",
            "Invalid UTC calendar fields.",
        ),
        (
            "signature-63-bytes",
            "invalid_signature",
            "/signature",
            "Detached signature encoding is invalid.",
        ),
        (
            "signature-a-number",
            "invalid_signature",
            "/signature",
            "Detached signature encoding is invalid.",
        ),
        (
            "signature-not-canonical",
            "invalid_signature",
            "/signature",
            "Detached signature encoding is invalid.",
        ),
    ),
)
def test_a_malformed_envelope_field_is_refused_at_its_position(
    fixture: _Fixture, case: str, code: str, pointer: str, detail: str
) -> None:
    """An envelope's malformed statement or signature encoding is refused at its field.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The change.
    code : str
        Expected reason code.
    pointer : str
        Expected position in the envelope.
    detail : str
        Expected fixed detail.
    """
    envelope = rfc8785.dumps(_changed(fixture, case))
    with pytest.raises(InputRefused) as refused:
        verify(
            fixture.content,
            schema_id=_MANIFEST,
            envelopes=(envelope,),
            registry=fixture.registry,
            resolver=_FileResolver(fixture.population),
            limits=fixture.limits,
            policy=_policy(),
            trust=fixture.trust,
        )
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (code, pointer, detail)
