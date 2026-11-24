# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — a statement's group certificate and its grants

"""Refuse evidence whose group certificate is unlisted, mismatched or does not grant it.

An independent producer builds each envelope from the public evidence-core contract
(``docs/contracts/evidence-core-v1.md``): the group-statement domain prefix and one line
feed before the RFC 8785 statement, signed by the published RFC 8032 section 7.1 test 2
key, which is the fixture's group key. Each case changes the statement or names a changed
certificate, and public ``verify`` must name the statement field the certificate does not
support. The re-signed original statement verifies unchanged, which shows the producer is
faithful to the contract.
"""

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from Crypto.Signature import eddsa
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import (
    _MANIFEST,
    _RFC8032_TEST_2,
    _Fixture,
    _statement,
)
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import VerificationReport, verify

_GROUP_PREFIX = b"GOTM-EMT-SIGNED-STATEMENT-V1\n"


def _encoded(data: bytes) -> str:
    """Return unpadded base64url text.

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


def _verify(
    fixture: _Fixture,
    tmp_path: Path,
    *,
    certificate: dict[str, Any] | None = None,
    statement: dict[str, Any] | None = None,
) -> VerificationReport:
    """Verify the original manifest with one contract-signed envelope.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for a changed certificate file.
    certificate : dict or None
        Changes to the original group certificate, which the statement then names; the
        original listed certificate when None.
    statement : dict or None
        Changes to the original evidence statement.

    Returns
    -------
    VerificationReport
        The complete report.
    """
    population = dict(fixture.population)
    signed = {**_statement(fixture.evidence), **(statement or {})}
    if certificate is not None:
        original = json.loads(fixture.object_bytes(signed["group_certificate_digest"]))
        data = rfc8785.dumps({**original, **certificate})
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        path = tmp_path / digest.removeprefix("sha256:")
        path.write_bytes(data)
        population[digest + "|jcs_content"] = path
        signed["group_certificate_digest"] = digest
    key = eddsa.import_private_key(bytes.fromhex(_RFC8032_TEST_2))
    signature = eddsa.new(key, "rfc8032").sign(_GROUP_PREFIX + rfc8785.dumps(signed))
    envelope = rfc8785.dumps({"signature": _encoded(signature), "statement": signed})
    return verify(
        fixture.content,
        schema_id=_MANIFEST,
        envelopes=(envelope,),
        registry=fixture.registry,
        resolver=_FileResolver(population),
        limits=fixture.limits,
        policy=_policy(),
        trust=fixture.trust,
    )


def _reasons(report: VerificationReport) -> set[tuple[str, str | None]]:
    """Return the report's reason codes and pointers.

    Parameters
    ----------
    report : VerificationReport
        The report.

    Returns
    -------
    set of tuple
        Each reason's code and pointer.
    """
    return {(reason.code, reason.pointer) for reason in report.reasons}


def test_the_contract_signed_original_statement_verifies(fixture: _Fixture, tmp_path: Path) -> None:
    """The original statement, re-signed by the independent producer, is eligible.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Unused certificate directory.
    """
    report = _verify(fixture, tmp_path)
    assert (report.authenticity, report.common_eligibility) == ("trusted", "eligible")
    assert _reasons(report) == {("domain_verifier_required", None)}


def test_a_signer_the_certificate_does_not_name_is_refused(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A statement naming another signer than the listed certificate's subject is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Unused certificate directory.
    """
    report = _verify(fixture, tmp_path, statement={"signer_key_id": "ed25519:" + "1" * 64})
    assert report.authenticity == "untrusted"
    assert ("invalid_delegation", "/statement/signer_key_id") in _reasons(report)


_CERTIFICATE = "/statement/group_certificate_digest"


@pytest.mark.parametrize(
    ("changes", "expected"),
    (
        ({"serial": "2"}, {("invalid_delegation", _CERTIFICATE)}),
        (
            {"subject_key_id": "ed25519:" + "0" * 64},
            {
                ("invalid_delegation", _CERTIFICATE),
                ("invalid_delegation", "/statement/signer_key_id"),
            },
        ),
        (
            {"allowed_purposes": ["deployment"]},
            {("invalid_delegation", _CERTIFICATE), ("invalid_delegation", "/statement/purpose")},
        ),
        ({"permitted_tool_segments": ["another_tool"]}, {("invalid_delegation", _CERTIFICATE)}),
        ({"public_key_base64url": "A" * 42 + "B"}, {("invalid_delegation", _CERTIFICATE)}),
        (
            {"public_key_base64url": _encoded(b"\xff" * 32)},
            {("invalid_delegation", _CERTIFICATE), ("invalid_signature", "/signature")},
        ),
    ),
    ids=(
        "not-among-the-snapshot-delegates",
        "another-subject",
        "purposes-without-evidence",
        "segments-without-the-toolkit",
        "public-key-not-canonical-base64url",
        "public-key-not-an-ed25519-point",
    ),
)
def test_an_unlisted_or_mismatched_certificate_is_refused(
    fixture: _Fixture, tmp_path: Path, changes: dict[str, Any], expected: set[tuple[str, str]]
) -> None:
    """Evidence naming a changed certificate is refused at each field it does not support.

    Every changed certificate is outside the trust snapshot's delegates, and each further
    change adds its own refusal: the subject, the purposes, the toolkit segment or the
    public key.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the changed certificate.
    changes : dict
        Changes to the original certificate.
    expected : set of tuple
        Reasons the report must contain.
    """
    report = _verify(fixture, tmp_path, certificate=changes)
    assert (report.authenticity, report.common_eligibility) == ("untrusted", "refused")
    assert expected <= _reasons(report)
