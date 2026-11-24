# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the current and archived trust snapshot sources

"""Refuse trust sources that are absent or of another kind, and use an archived snapshot.

Each case verifies the original manifest and evidence through the public ``verify`` with the
trust context's bootstrap policy, current or archived snapshot reference changed. A source that
is not JSON is refused at its reference, and a snapshot that is a JSON object of another shape
is refused as an invalid control shape. A historical evaluation whose archived snapshot is
absent is refused as unavailable, and one that archives the original snapshot verifies as
historical only.
"""

import dataclasses
import hashlib
from pathlib import Path

import pytest
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    BlobRef,
    InputRefused,
    ReferenceUnavailable,
    TrustContext,
    VerificationReport,
    verify,
)


def _verify(
    fixture: _Fixture, trust: TrustContext, population: dict[str, Path]
) -> VerificationReport:
    """Verify the original manifest and evidence under a changed trust context.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    trust : TrustContext
        The trust context.
    population : dict
        The resolver population.

    Returns
    -------
    VerificationReport
        The complete report.
    """
    return verify(
        fixture.content,
        schema_id=_MANIFEST,
        envelopes=(fixture.evidence,),
        registry=fixture.registry,
        resolver=_FileResolver(population),
        limits=fixture.limits,
        policy=_policy(),
        trust=trust,
    )


def _stored(fixture: _Fixture, tmp_path: Path, data: bytes) -> tuple[BlobRef, dict[str, Path]]:
    """Store bytes under a snapshot reference and return it with the extended population.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the file.
    data : bytes
        The bytes.

    Returns
    -------
    tuple
        The reference and the population.
    """
    original = fixture.trust.current_snapshot_ref
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    path = tmp_path / digest.removeprefix("sha256:")
    path.write_bytes(data)
    reference = BlobRef(
        digest, str(len(data)), original.media_type, original.digest_basis, original.schema_id
    )
    return reference, {**fixture.population, digest + "|" + original.digest_basis: path}


@pytest.mark.parametrize("field", ("current_snapshot_ref", "archived_snapshot_ref"))
@pytest.mark.parametrize(
    ("data", "code", "pointer", "detail"),
    (
        (b"not json", "invalid_json", None, "Input is not valid strict JSON."),
        (b"{}", "invalid_schema", "", "Native control shape is invalid."),
    ),
    ids=("not-json", "another-shape"),
)
def test_a_snapshot_that_is_no_trust_snapshot_is_refused(
    fixture: _Fixture,
    tmp_path: Path,
    field: str,
    data: bytes,
    code: str,
    pointer: str | None,
    detail: str,
) -> None:
    """A current or archived snapshot that is not JSON, or of another shape, is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the snapshot file.
    field : str
        The changed trust reference.
    data : bytes
        The snapshot's bytes.
    code : str
        Expected reason code.
    pointer : str or None
        Expected pointer; the changed reference's own position when None.
    detail : str
        Expected fixed detail.
    """
    reference, population = _stored(fixture, tmp_path, data)
    if field == "archived_snapshot_ref":
        trust = dataclasses.replace(
            fixture.trust, evaluation_mode="historical", archived_snapshot_ref=reference
        )
    else:
        trust = dataclasses.replace(fixture.trust, current_snapshot_ref=reference)
    with pytest.raises(InputRefused) as refused:
        _verify(fixture, trust, population)
    reason = refused.value.reason
    expected = "/trust/" + field if pointer is None else pointer
    assert (reason.code, reason.pointer, reason.detail) == (code, expected, detail)


def test_a_bootstrap_policy_that_is_not_json_is_refused(fixture: _Fixture, tmp_path: Path) -> None:
    """A bootstrap policy whose bytes are not JSON is refused as that subject, at its root.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the policy file.
    """
    original = fixture.trust.bootstrap_policy_ref
    data = b"not json"
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    path = tmp_path / digest.removeprefix("sha256:")
    path.write_bytes(data)
    reference = dataclasses.replace(original, digest=digest, byte_length=str(len(data)))
    population = {**fixture.population, digest + "|" + original.digest_basis: path}
    trust = dataclasses.replace(fixture.trust, bootstrap_policy_ref=reference)
    with pytest.raises(InputRefused) as refused:
        _verify(fixture, trust, population)
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.subject_digest) == ("invalid_json", "", digest)


def test_an_absent_archived_snapshot_is_unavailable(fixture: _Fixture) -> None:
    """A historical evaluation whose archived snapshot cannot be resolved is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    original = fixture.trust.current_snapshot_ref
    absent = dataclasses.replace(original, digest="sha256:" + "1" * 64)
    trust = dataclasses.replace(
        fixture.trust, evaluation_mode="historical", archived_snapshot_ref=absent
    )
    with pytest.raises(ReferenceUnavailable) as unavailable:
        _verify(fixture, trust, dict(fixture.population))
    assert unavailable.value.reason.code == "reference_unavailable"


def test_the_original_snapshot_archived_verifies_as_historical_only(fixture: _Fixture) -> None:
    """A historical evaluation over the original snapshot is trusted and marked historical.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    trust = dataclasses.replace(
        fixture.trust,
        evaluation_mode="historical",
        archived_snapshot_ref=fixture.trust.current_snapshot_ref,
    )
    report = _verify(fixture, trust, dict(fixture.population))
    assert (report.structure, report.authenticity) == ("valid", "trusted")
    assert ("historical_only", None) in {(reason.code, reason.pointer) for reason in report.reasons}
