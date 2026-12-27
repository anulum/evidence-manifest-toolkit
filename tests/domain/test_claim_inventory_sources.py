# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the manifest's claim inventory

"""Refuse a claim inventory with repeated identities and admit a measured claim.

The original manifest's claims are changed one way per case and the result passes through
the public ``seal`` and ``verify``. A repeated claim identity is refused by seal and reported
by verify at the repeated claim. A measured claim, with its four measurement references
pointing at a stored object, seals unchanged and every reference is observed. A malformed
claim is refused by the manifest schema first, at its position. So is a digest that ends with
a line feed.
"""

import copy
import json
from collections.abc import Callable
from typing import Any

import pytest
import rfc8785
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import InputRefused, VerificationReport, seal, verify

_MEASUREMENT = ("target_ref", "instrument_ref", "acceptance_record_ref", "uncertainty_record_ref")


def _manifest(fixture: _Fixture, change: Callable[[dict[str, Any]], None]) -> bytes:
    """Return the canonical bytes of the original manifest after one change.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    change : callable
        Changes the decoded manifest in place.

    Returns
    -------
    bytes
        The changed manifest.
    """
    value = copy.deepcopy(json.loads(fixture.content))
    change(value)
    data: bytes = rfc8785.dumps(value)
    return data


def _seal(fixture: _Fixture, data: bytes) -> bytes:
    """Seal manifest bytes, unsigned, and return the canonical content.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    data : bytes
        The manifest.

    Returns
    -------
    bytes
        The sealed canonical content.
    """
    result = seal(
        data,
        schema_id=_MANIFEST,
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
    )
    return result.canonical_content


def _verify(fixture: _Fixture, data: bytes) -> VerificationReport:
    """Verify manifest bytes without envelopes under the original policy and trust.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    data : bytes
        The manifest.

    Returns
    -------
    VerificationReport
        The complete report.
    """
    return verify(
        data,
        schema_id=_MANIFEST,
        envelopes=(),
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
        policy=_policy(),
        trust=fixture.trust,
    )


def _repeat_first_identity(value: dict[str, Any]) -> None:
    """Give the second claim the first claim's identity.

    Parameters
    ----------
    value : dict
        The decoded manifest.
    """
    value["claims"][1]["claim_id"] = value["claims"][0]["claim_id"]


def test_a_repeated_claim_identity_is_refused_by_seal(fixture: _Fixture) -> None:
    """Seal refuses a claim inventory whose second claim repeats the first identity.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, _manifest(fixture, _repeat_first_identity))
    reason = refused.value.reason
    assert (reason.code, reason.pointer) == ("invalid_claim", "/claims/1/claim_id")


def test_a_repeated_claim_identity_is_reported_by_verify(fixture: _Fixture) -> None:
    """Verify reports the repeated identity at the repeated claim, as an invalid structure.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    report = _verify(fixture, _manifest(fixture, _repeat_first_identity))
    assert (report.structure, report.common_eligibility) == ("invalid", "refused")
    assert ("invalid_claim", "/claims/1/claim_id") in {
        (reason.code, reason.pointer) for reason in report.reasons
    }


def _measured(value: dict[str, Any]) -> None:
    """Make the first claim a measured claim whose references point at a stored object.

    Parameters
    ----------
    value : dict
        The decoded manifest.
    """
    claim = value["claims"][0]
    stored = claim["scope"]["conditions_ref"]
    claim["origin"] = "measured"
    claim["evidence_maturity"] = "measured"
    claim["measurement"] = {name: dict(stored) for name in _MEASUREMENT}


def test_a_measured_claim_seals_and_its_references_are_observed(fixture: _Fixture) -> None:
    """A measured claim seals unchanged, and verify observes each measurement reference.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    data = _manifest(fixture, _measured)
    assert _seal(fixture, data) == data
    report = _verify(fixture, data)
    assert (report.structure, report.availability) == ("valid", "complete")
    observed = {observation.pointer for observation in report.reference_observations}
    assert {"/claims/0/measurement/" + name for name in _MEASUREMENT} <= observed


def _measured_without(value: dict[str, Any]) -> None:
    """Make the first claim measured with only two of its four measurement references.

    Parameters
    ----------
    value : dict
        The decoded manifest.
    """
    _measured(value)
    for name in _MEASUREMENT[2:]:
        del value["claims"][0]["measurement"][name]


@pytest.mark.parametrize(
    ("change", "pointer"),
    (
        (lambda value: value.__setitem__("claims", {}), "/claims"),
        (lambda value: value["claims"].__setitem__(0, "not a claim"), "/claims/0"),
        (lambda value: value["claims"][0].pop("statement"), "/claims/0"),
        (_measured_without, "/claims/0/measurement"),
    ),
    ids=("claims-not-a-list", "claim-not-an-object", "statement-absent", "measurement-incomplete"),
)
def test_a_malformed_claim_is_refused_by_the_manifest_schema(
    fixture: _Fixture, change: Callable[[dict[str, Any]], None], pointer: str
) -> None:
    """The manifest schema refuses a malformed claim inventory at its position first.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    change : callable
        The malformation.
    pointer : str
        Expected position.
    """
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, _manifest(fixture, change))
    assert (refused.value.reason.code, refused.value.reason.pointer) == ("invalid_schema", pointer)


def _end_digest(value: dict[str, Any]) -> None:
    """End the subject digest of the first claim with a line feed.

    Parameters
    ----------
    value : dict
        The decoded manifest.
    """
    value["claims"][0]["scope"]["subject_digest"] += "\n"


def test_a_digest_that_ends_with_a_line_feed_is_refused(fixture: _Fixture) -> None:
    """Seal refuses, and verify reports, a line feed after the last digit of a digest.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    pointer = "/claims/0/scope/subject_digest"
    data = _manifest(fixture, _end_digest)
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, data)
    assert (refused.value.reason.code, refused.value.reason.pointer) == ("invalid_schema", pointer)
    report = _verify(fixture, data)
    assert (report.structure, report.common_eligibility) == ("invalid", "refused")
    assert ("invalid_schema", pointer) in {
        (reason.code, reason.pointer) for reason in report.reasons
    }
