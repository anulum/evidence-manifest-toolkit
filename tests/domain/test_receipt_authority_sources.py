# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the authority of a received statement

"""Report every receipt that its selected authority does not support, through public verify.

The original evidence envelope is verified under one changed input per case: its signature,
the resolver population, the envelope supplied as evidence, the evaluation time or the
bootstrap declaration. The report is ineligible and names the statement field that the
selected authority does not support.
"""

import base64
import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from tests.domain.test_bootstrap_declaration_sources import _bytes, _declaring, _operational
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture, _statement
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import Utc, VerificationPolicy, VerificationReport, verify


def _verify(
    fixture: _Fixture,
    *,
    envelopes: tuple[bytes, ...] | None = None,
    policy: VerificationPolicy | None = None,
    trust: Any = None,
    population: dict[str, Path] | None = None,
) -> VerificationReport:
    """Verify the original manifest with one changed input.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    envelopes : tuple of bytes or None
        Supplied evidence; the original envelope when None.
    policy : VerificationPolicy or None
        Selected policy; the original one when None.
    trust : TrustContext or None
        Trust selection; the original one when None.
    population : dict or None
        Resolver population; the original one when None.

    Returns
    -------
    VerificationReport
        The complete report.
    """
    return verify(
        fixture.content,
        schema_id=_MANIFEST,
        envelopes=(fixture.evidence,) if envelopes is None else envelopes,
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population if population is None else population),
        limits=fixture.limits,
        policy=_policy() if policy is None else policy,
        trust=fixture.trust if trust is None else trust,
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


def test_the_original_evidence_is_eligible(fixture: _Fixture) -> None:
    """The unchanged inputs verify as trusted and eligible, apart from the domain verdict.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    report = _verify(fixture)
    assert (report.authenticity, report.common_eligibility) == ("trusted", "eligible")
    assert _reasons(report) == {("domain_verifier_required", None)}


def test_a_changed_signature_does_not_verify(fixture: _Fixture) -> None:
    """One flipped signature bit is an invalid signature of the whole message.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    envelope = json.loads(fixture.evidence)
    encoded = envelope["signature"]
    signature = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    flipped = bytes([signature[0] ^ 1]) + signature[1:]
    envelope["signature"] = base64.urlsafe_b64encode(flipped).rstrip(b"=").decode("ascii")
    report = _verify(fixture, envelopes=(_bytes(envelope),))
    assert (report.authenticity, report.common_eligibility) == ("untrusted", "refused")
    assert ("invalid_signature", "/signature") in _reasons(report)


def test_an_unavailable_group_certificate_leaves_the_receipt_unauthorised(
    fixture: _Fixture,
) -> None:
    """Without the statement's group certificate the receipt has no authority to check.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    certificate = _statement(fixture.evidence)["group_certificate_digest"]
    population = {
        key: path
        for key, path in fixture.population.items()
        if not key.startswith(certificate + "|")
    }
    assert len(population) == len(fixture.population) - 2
    report = _verify(fixture, population=population)
    assert (report.availability, report.common_eligibility) == ("partial", "refused")
    assert ("reference_unavailable", "/group_certificate_digest") in _reasons(report)


@pytest.mark.parametrize("purpose", ("trust_snapshot", "group_certificate"))
def test_a_root_control_envelope_is_no_manifest_receipt(fixture: _Fixture, purpose: str) -> None:
    """A root control envelope supplied as evidence fails the manifest's scope and purpose.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    purpose : str
        The control envelope supplied.
    """
    report = _verify(fixture, envelopes=(fixture.control(purpose),))
    assert report.common_eligibility == "refused"
    assert {
        ("scope_missing", "/statement/content_digest"),
        ("scope_missing", "/statement/content_byte_length"),
        ("scope_missing", "/statement/content_schema_id"),
        ("scope_missing", "/statement/purpose"),
    } <= _reasons(report)


@pytest.mark.parametrize(
    ("purpose", "schema_id"),
    (
        ("trust_snapshot", "evidence_manifest_toolkit.trust_snapshot.v1"),
        ("group_certificate", "evidence_manifest_toolkit.group_certificate.v1"),
    ),
)
def test_a_root_control_envelope_authenticates_its_own_control_content(
    fixture: _Fixture, purpose: str, schema_id: str
) -> None:
    """Over its own control content a root control envelope is trusted.

    Only the policy's required manifest claims remain missing, since control content
    carries no claims.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    purpose : str
        The control envelope.
    schema_id : str
        The schema of its content.
    """
    envelope = fixture.control(purpose)
    report = verify(
        fixture.object_bytes(_statement(envelope)["content_digest"]),
        schema_id=schema_id,
        envelopes=(envelope,),
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
        policy=_policy(),
        trust=fixture.trust,
    )
    assert report.authenticity == "trusted"
    assert _reasons(report) == {("scope_missing", "/claims"), ("scope_missing", None)}


def test_a_root_control_envelope_under_another_root_is_untrusted(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """Under an operational bootstrap the fixture root's control receipt is untrusted.

    Its bootstrap digest and signer name the fixture declaration and root, not the
    selected operational ones.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the declaration file.
    """
    changed, trust, _ = _declaring(fixture, tmp_path, _bytes(_operational(fixture)))
    report = _verify(changed, envelopes=(fixture.control("trust_snapshot"),), trust=trust)
    assert {
        ("untrusted_root", "/statement/bootstrap_policy_digest"),
        ("untrusted_root", "/statement/signer_key_id"),
    } <= _reasons(report)


def test_evaluation_at_the_certificate_expiry_is_outside_its_window(fixture: _Fixture) -> None:
    """The certificate's half-open window excludes its own not_after instant.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    digest = _statement(fixture.evidence)["group_certificate_digest"]
    certificate = json.loads(fixture.object_bytes(digest))
    trust = dataclasses.replace(fixture.trust, evaluation_time=Utc(certificate["not_after"]))
    report = _verify(fixture, trust=trust)
    assert report.common_eligibility == "refused"
    assert ("invalid_delegation", "/statement/group_certificate_digest") in _reasons(report)
