# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the selected policy document

"""Refuse every malformed policy document and apply an operational one through verify.

The public ``verify`` reads the policy document that the caller's policy reference selects.
Each case replaces the original fixture's document with changed bytes. A malformed document
is a configuration error at its field. An operational document is admitted: its evaluation
time qualification stays unavailable, and a principal, role or segment that the group
certificate does not grant leaves the receipt unauthorised.
"""

import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    BlobRef,
    ConfigurationError,
    VerificationReport,
    verify,
)

# The operational wire's fixed procedure texts, as the documented policy contract states them.
_OPERATIONAL_NAMESPACE = "OWNER_LOCAL_VERIFICATION_POLICY_V1"
_OPERATIONAL_TIME_RULE = (
    "Explicit caller UTC under original half-open snapshot/certificate windows; "
    "independently qualified evaluation-time source required."
)
_OPERATIONAL_ROOT_RULE = (
    "Existing independently owner-approved local bootstrap/current configuration; "
    "no artifact approval or root provisioning."
)
_CLOCK_FIELD = "required_evaluation_time_qualification"
_CLOCK = {
    "requirement": (
        "independent previously accepted clock/time-selection method and full "
        "source/capture/controller identity"
    ),
    "clock_qualification_ref": None,
    "actual_qualification": "unavailable",
    "caller_utc_string_is_qualification": False,
    "source_contract": (
        "Existing selected common8 UTC/time qualification boundary; this explicit prospective "
        "policy extension needs affected selection and adds no TrustContext field."
    ),
}
_INVALID = "Invalid local trust or policy configuration."
_UNSUPPORTED = "Unsupported local trust or policy configuration."


def _original(fixture: _Fixture) -> dict[str, Any]:
    """Return the original fixture policy document.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.

    Returns
    -------
    dict
        Its decoded value.
    """
    reference = _policy().policy_ref
    path = fixture.population[reference.digest + "|" + reference.digest_basis]
    value: dict[str, Any] = json.loads(path.read_bytes())
    return value


def _operational(fixture: _Fixture, **changes: Any) -> dict[str, Any]:
    """Return an operational policy document requiring the fixture certificate's grants.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    **changes : Any
        Changed fields.

    Returns
    -------
    dict
        The document.
    """
    original = _original(fixture)
    return {
        "namespace": _OPERATIONAL_NAMESPACE,
        "required_claim_ids": original["required_claim_ids"],
        "required_purposes": ["evidence"],
        "required_principal": original["required_principal"],
        "required_role": original["required_role"],
        "required_segment": original["required_segment"],
        "required_closure": original["required_closure"],
        "time_rule": _OPERATIONAL_TIME_RULE,
        "root_and_key_rule": _OPERATIONAL_ROOT_RULE,
        _CLOCK_FIELD: dict(_CLOCK),
        **changes,
    }


def _verify(fixture: _Fixture, tmp_path: Path, data: bytes) -> tuple[VerificationReport, str]:
    """Verify the original manifest under a policy reference selecting the given document.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the document file.
    data : bytes
        The document's bytes.

    Returns
    -------
    tuple
        The report and the document's digest.
    """
    policy = _policy()
    original = policy.policy_ref
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    path = tmp_path / (digest.removeprefix("sha256:") + ".json")
    path.write_bytes(data)
    reference = BlobRef(
        digest, str(len(data)), original.media_type, original.digest_basis, original.schema_id
    )
    report = verify(
        fixture.content,
        schema_id=_MANIFEST,
        envelopes=(fixture.evidence,),
        registry=fixture.registry,
        resolver=_FileResolver({**fixture.population, digest + "|" + original.digest_basis: path}),
        limits=fixture.limits,
        policy=dataclasses.replace(policy, policy_ref=reference),
        trust=fixture.trust,
    )
    return report, digest


def _bytes(value: object) -> bytes:
    """Return compact sorted JSON bytes.

    Parameters
    ----------
    value : object
        The document.

    Returns
    -------
    bytes
        Its bytes.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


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


def _fixture_case(fixture: _Fixture, case: str) -> dict[str, Any]:
    """Return the fixture document changed for one malformed case.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The malformed document.

    Returns
    -------
    dict
        The document.
    """
    original = _original(fixture)
    if case in ("namespace-absent", "role-absent"):
        absent = "namespace" if case == "namespace-absent" else "required_role"
        return {name: value for name, value in original.items() if name != absent}
    changes: dict[str, dict[str, Any]] = {
        "namespace-unknown": {"namespace": "OTHER_POLICY_NAMESPACE"},
        "namespace-not-text": {"namespace": 3},
        "extra-member": {"extra": 1},
        "claims-not-a-list": {"required_claim_ids": "common8-author-input"},
        "claims-repeated": {"required_claim_ids": ["common8-author-input"] * 2},
        "purpose-unknown": {"required_purposes": ["other"]},
        "principal-empty": {"required_principal": ""},
        "segment-not-an-identifier": {"required_segment": "Not-An-Identifier"},
        "time-rule-changed": {"time_rule": "Any clock."},
        "source-chain-not-an-object": {"source_chain_ref": []},
        "source-chain-changed": {
            "source_chain_ref": {**original["source_chain_ref"], "path": "another/source.json"}
        },
        "clock-qualified-in-the-fixture": {
            _CLOCK_FIELD: {**_CLOCK, "actual_qualification": "qualified"}
        },
    }
    return {**original, **changes[case]}


@pytest.mark.parametrize(
    ("case", "pointer", "detail"),
    (
        ("namespace-absent", "/namespace", _INVALID),
        ("namespace-unknown", "/namespace", _UNSUPPORTED),
        ("namespace-not-text", "/namespace", _INVALID),
        ("role-absent", "/required_role", _INVALID),
        ("extra-member", "/extra", _INVALID),
        ("claims-not-a-list", "/required_claim_ids", _INVALID),
        ("claims-repeated", "/required_claim_ids", _INVALID),
        ("purpose-unknown", "/required_purposes", _INVALID),
        ("principal-empty", "/required_principal", _INVALID),
        ("segment-not-an-identifier", "/required_segment", _INVALID),
        ("time-rule-changed", "/time_rule", _INVALID),
        ("source-chain-not-an-object", "/source_chain_ref", _INVALID),
        ("source-chain-changed", "/source_chain_ref", _INVALID),
        ("clock-qualified-in-the-fixture", "/" + _CLOCK_FIELD + "/actual_qualification", _INVALID),
    ),
)
def test_malformed_fixture_policy_is_refused_at_its_field(
    fixture: _Fixture, tmp_path: Path, case: str, pointer: str, detail: str
) -> None:
    """A fixture policy document with a malformed or changed field is refused at it.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the document file.
    case : str
        The malformed document.
    pointer : str
        Expected configuration pointer.
    detail : str
        Expected fixed detail.
    """
    data = _bytes(_fixture_case(fixture, case))
    with pytest.raises(ConfigurationError) as refused:
        _verify(fixture, tmp_path, data)
    reason = refused.value.reason
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    assert (reason.code, reason.subject_digest, reason.pointer, reason.detail) == (
        "configuration_error",
        digest,
        pointer,
        detail,
    )


def test_a_policy_document_that_is_no_object_leaves_the_policy_unavailable(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A document that is no JSON object is refused as a schema failure when acquired.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the document file.
    """
    report, _ = _verify(fixture, tmp_path, b"[]")
    assert report.common_eligibility == "refused"
    assert {("invalid_schema", ""), ("policy_unavailable", None)} <= _reasons(report)


_CLOCK_CASES: dict[str, tuple[Any, str]] = {
    "not-an-object": ([], ""),
    "member-missing": (
        {name: value for name, value in _CLOCK.items() if name != "requirement"},
        "/requirement",
    ),
    "extra-member": ({**_CLOCK, "extra": 1}, "/extra"),
    "requirement-changed": ({**_CLOCK, "requirement": "any clock"}, "/requirement"),
    "qualification-empty": ({**_CLOCK, "actual_qualification": ""}, "/actual_qualification"),
    "reference-malformed": (
        {**_CLOCK, "clock_qualification_ref": {"digest": "sha256:0"}},
        "/clock_qualification_ref",
    ),
}


@pytest.mark.parametrize("case", tuple(_CLOCK_CASES))
def test_malformed_evaluation_time_qualification_is_refused(
    fixture: _Fixture, tmp_path: Path, case: str
) -> None:
    """An operational clock declaration with a malformed field is refused at it.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the document file.
    case : str
        The malformed declaration.
    """
    clock, suffix = _CLOCK_CASES[case]
    data = _bytes(_operational(fixture, **{_CLOCK_FIELD: clock}))
    with pytest.raises(ConfigurationError) as refused:
        _verify(fixture, tmp_path, data)
    assert refused.value.reason.pointer == "/" + _CLOCK_FIELD + suffix


@pytest.mark.parametrize("qualified", (False, True))
def test_operational_policy_leaves_the_evaluation_time_unqualified(
    fixture: _Fixture, tmp_path: Path, qualified: bool
) -> None:
    """An operational document is admitted, and its time qualification stays unavailable.

    With or without a declared qualification reference, no qualification source is
    selected, so the report names the policy's clock qualification as unavailable.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the document file.
    qualified : bool
        Whether the declaration names a qualification reference.
    """
    clock: dict[str, Any] = dict(_CLOCK)
    if qualified:
        catalogue = fixture.registry.snapshot_ref
        clock["clock_qualification_ref"] = {
            "digest": catalogue.digest,
            "byte_length": catalogue.byte_length,
            "media_type": catalogue.media_type,
            "digest_basis": catalogue.digest_basis,
            "schema_id": catalogue.schema_id,
        }
        clock["actual_qualification"] = "qualified-by-the-owner"
    report, _ = _verify(fixture, tmp_path, _bytes(_operational(fixture, **{_CLOCK_FIELD: clock})))
    assert (report.authenticity, report.common_eligibility) == ("trusted", "refused")
    assert _reasons(report) == {
        ("domain_verifier_required", None),
        ("policy_unavailable", "/" + _CLOCK_FIELD + "/clock_qualification_ref"),
    }


@pytest.mark.parametrize(
    ("field", "pointer"),
    (
        ("required_principal", "/statement/signer_key_id"),
        ("required_role", "/statement/group_certificate_digest"),
        ("required_segment", "/statement/group_certificate_digest"),
    ),
)
def test_operational_grant_the_certificate_lacks_leaves_the_receipt_unauthorised(
    fixture: _Fixture, tmp_path: Path, field: str, pointer: str
) -> None:
    """A required principal, role or segment the group certificate lacks is a delegation failure.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the document file.
    field : str
        The changed requirement.
    pointer : str
        The statement field the certificate does not support.
    """
    data = _bytes(_operational(fixture, **{field: "not_granted_by_the_certificate"}))
    report, _ = _verify(fixture, tmp_path, data)
    assert report.authenticity == "untrusted"
    assert ("invalid_delegation", pointer) in _reasons(report)
