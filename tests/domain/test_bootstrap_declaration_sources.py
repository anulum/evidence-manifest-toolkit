# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the caller's bootstrap declaration

"""Refuse every malformed bootstrap declaration and admit an operational one through verify.

The public ``verify`` reads the caller's bootstrap declaration through the trust context
before any trust snapshot. Each case replaces the original fixture's declaration with
changed bytes: either the fixture namespace, whose bytes are pinned, or the operational
namespace, whose root must be a published key other than the fixture's and whose catalogue
must be a registry snapshot. A malformed declaration is a configuration error at its field.
"""

import base64
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from tests.domain.test_caller_configuration_sources import _policy, _verify
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import BlobRef, ConfigurationError, InputRefused, verify

# The public key of RFC 8032 section 7.1 test 2; test 1's key is the fixture's own root.
_RFC8032_TEST_2_PUBLIC = bytes.fromhex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
)
_INVALID = "Invalid local trust or policy configuration."
_UNSUPPORTED = "Unsupported local trust or policy configuration."
_OUTSIDE = "Fixture root is outside the selected operational namespace."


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


def _bytes(value: object) -> bytes:
    """Return compact sorted JSON bytes.

    Parameters
    ----------
    value : object
        The declaration.

    Returns
    -------
    bytes
        Its bytes.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _original(fixture: _Fixture) -> dict[str, Any]:
    """Return the original fixture declaration.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.

    Returns
    -------
    dict
        Its decoded value.
    """
    reference = fixture.trust.bootstrap_policy_ref
    path = fixture.population[reference.digest + "|" + reference.digest_basis]
    value: dict[str, Any] = json.loads(path.read_bytes())
    return value


def _operational(fixture: _Fixture, **changes: Any) -> dict[str, Any]:
    """Return a valid operational declaration with some fields changed.

    Its key identifier is the published form, ``ed25519:`` and the key's SHA-256.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, whose registry snapshot is the catalogue.
    **changes : Any
        Changed fields.

    Returns
    -------
    dict
        The declaration.
    """
    catalogue = fixture.registry.snapshot_ref
    return {
        "root_key_id": "ed25519:" + hashlib.sha256(_RFC8032_TEST_2_PUBLIC).hexdigest(),
        "root_public_key_base64url": _encoded(_RFC8032_TEST_2_PUBLIC),
        "profile_id": _original(fixture)["profile_id"],
        "canonical_profile": "rfc8785-jcs-v1",
        "schema_catalogue_ref": {
            "digest": catalogue.digest,
            "byte_length": catalogue.byte_length,
            "media_type": catalogue.media_type,
            "digest_basis": catalogue.digest_basis,
            "schema_id": catalogue.schema_id,
        },
        **changes,
    }


def _declaring(fixture: _Fixture, tmp_path: Path, data: bytes) -> tuple[_Fixture, Any, str]:
    """Return library inputs whose trust context selects the given declaration bytes.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the declaration file.
    data : bytes
        The declaration's bytes.

    Returns
    -------
    tuple
        The changed inputs, their trust context and the declaration's digest.
    """
    original = fixture.trust.bootstrap_policy_ref
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    path = tmp_path / (digest.removeprefix("sha256:") + ".json")
    path.write_bytes(data)
    reference = BlobRef(
        digest, str(len(data)), original.media_type, original.digest_basis, original.schema_id
    )
    population = {**fixture.population, digest + "|" + original.digest_basis: path}
    trust = dataclasses.replace(fixture.trust, bootstrap_policy_ref=reference)
    return dataclasses.replace(fixture, population=population), trust, digest


def _refusal(fixture: _Fixture, tmp_path: Path, data: bytes) -> tuple[str, str | None, str]:
    """Return the configuration refusal of a verification under a changed declaration.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the declaration file.
    data : bytes
        The declaration's bytes.

    Returns
    -------
    tuple
        The refusal's pointer and detail, and the declaration's digest.
    """
    changed, trust, digest = _declaring(fixture, tmp_path, data)
    with pytest.raises(ConfigurationError) as refused:
        _verify(changed, trust=trust, policy=_policy())
    reason = refused.value.reason
    assert (reason.code, reason.subject_digest) == ("configuration_error", digest)
    assert reason.pointer is not None
    return reason.pointer, reason.detail, digest


_FIXTURE_CASES: dict[str, tuple[dict[str, Any], str, str]] = {
    "profile-missing": ({"profile_id": None}, "/profile_id", _INVALID),
    "extra-member": ({"extra": 1}, "/extra", _INVALID),
    "other-profile": ({"profile_id": "other.profile.v1"}, "/profile_id", _UNSUPPORTED),
    "profile-not-text": ({"profile_id": 3}, "/profile_id", _INVALID),
    "operational-not-false": ({"operational": 0}, "/operational", _INVALID),
    "hardware-signer-enrolled": (
        {"enrolled_hardware_signer": "ed25519:" + "0" * 64},
        "/enrolled_hardware_signer",
        _INVALID,
    ),
}


@pytest.mark.parametrize("case", tuple(_FIXTURE_CASES))
def test_malformed_fixture_declaration_is_refused_at_its_field(
    fixture: _Fixture, tmp_path: Path, case: str
) -> None:
    """A fixture declaration with a missing, extra or changed field is refused at it.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the declaration file.
    case : str
        The malformed declaration.
    """
    changes, pointer, detail = _FIXTURE_CASES[case]
    value = {**_original(fixture), **changes}
    if case == "profile-missing":
        del value["profile_id"]
    assert _refusal(fixture, tmp_path, _bytes(value))[:2] == (pointer, detail)


def test_fixture_declaration_bytes_are_pinned(fixture: _Fixture, tmp_path: Path) -> None:
    """The fixture's own values in other bytes are refused at the document.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the declaration file.
    """
    data = json.dumps(_original(fixture), sort_keys=True, indent=1).encode("ascii")
    assert _refusal(fixture, tmp_path, data)[:2] == ("", _INVALID)


def test_non_object_declaration_is_refused_before_it_is_parsed(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A declaration that is no JSON object is refused when the context is acquired.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the declaration file.
    """
    changed, trust, digest = _declaring(fixture, tmp_path, b"[]")
    with pytest.raises(InputRefused) as refused:
        _verify(changed, trust=trust, policy=_policy())
    assert (refused.value.reason.code, refused.value.reason.subject_digest) == (
        "invalid_schema",
        digest,
    )


def _operational_case(fixture: _Fixture, case: str) -> dict[str, Any]:
    """Return the operational declaration changed for one malformed case.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The malformed declaration.

    Returns
    -------
    dict
        The declaration.
    """
    catalogue = _operational(fixture)["schema_catalogue_ref"]
    original = _original(fixture)
    changes: dict[str, dict[str, Any]] = {
        "canonical-profile-other": {"canonical_profile": "other-jcs-v1"},
        "canonical-profile-not-text": {"canonical_profile": 1},
        "public-key-not-text": {"root_public_key_base64url": 1},
        "public-key-not-base64url": {"root_public_key_base64url": "!!"},
        "public-key-not-32-bytes": {
            "root_public_key_base64url": _encoded(_RFC8032_TEST_2_PUBLIC[:31])
        },
        "key-id-of-another-key": {"root_key_id": "ed25519:" + "0" * 64},
        "catalogue-absent": {"schema_catalogue_ref": None},
        "catalogue-raw-bytes": {"schema_catalogue_ref": {**catalogue, "digest_basis": "raw_bytes"}},
        "fixture-root": {
            "root_key_id": original["fixture_root_key_id"],
            "root_public_key_base64url": original["fixture_root_public_key_base64url"],
        },
    }
    return _operational(fixture, **changes[case])


@pytest.mark.parametrize(
    ("case", "pointer", "detail"),
    (
        ("canonical-profile-other", "/canonical_profile", _UNSUPPORTED),
        ("canonical-profile-not-text", "/canonical_profile", _INVALID),
        ("public-key-not-text", "/root_public_key_base64url", _INVALID),
        ("public-key-not-base64url", "/root_public_key_base64url", _INVALID),
        ("public-key-not-32-bytes", "/root_key_id", _INVALID),
        ("key-id-of-another-key", "/root_key_id", _INVALID),
        ("catalogue-absent", "/schema_catalogue_ref", _INVALID),
        ("catalogue-raw-bytes", "/schema_catalogue_ref", _INVALID),
        ("fixture-root", "/root_key_id", _OUTSIDE),
    ),
)
def test_malformed_operational_declaration_is_refused_at_its_field(
    fixture: _Fixture, tmp_path: Path, case: str, pointer: str, detail: str
) -> None:
    """An operational declaration with a malformed profile, root or catalogue is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the declaration file.
    case : str
        The malformed declaration.
    pointer : str
        Expected configuration pointer.
    detail : str
        Expected fixed detail.
    """
    data = _bytes(_operational_case(fixture, case))
    assert _refusal(fixture, tmp_path, data)[:2] == (pointer, detail)


def test_operational_declaration_leaves_the_fixture_statements_untrusted(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """An operational root is admitted as a declaration but does not trust fixture issuers.

    The original statements were issued by the fixture root, so under another operational
    root the verification completes as untrusted at their issuer identifiers.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the declaration file.
    """
    changed, trust, _ = _declaring(fixture, tmp_path, _bytes(_operational(fixture)))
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
    assert report.authenticity == "untrusted"
    assert report.common_eligibility == "refused"
    untrusted = {reason.pointer for reason in report.reasons if reason.code == "untrusted_root"}
    assert untrusted == {"/issuer_root_key_id"}
