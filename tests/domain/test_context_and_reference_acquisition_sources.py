# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — trust context sources and full-reference acquisition

"""Refuse a trust context source of another declared type or an empty window, and text from a resolver.

Each case verifies the original manifest and evidence through the public ``verify``. A current
snapshot reference that declares the manifest schema conflicts with its native type, and a
current snapshot that expires when it is issued is refused at its expiry. A resolver that
answers a full reference, the manifest payload or the current snapshot, with text instead of
bytes is refused as a local configuration fault.
"""

import dataclasses
import hashlib
import json
from pathlib import Path
from typing import cast

import pytest
import rfc8785
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    BlobRef,
    ConfigurationError,
    InputRefused,
    TrustContext,
    VerificationReport,
    verify,
)


class _TextFor(_FileResolver):
    """Answer one full reference with text, and every other one from files."""

    def __init__(self, population: dict[str, Path], digest: str) -> None:
        """Retain the files and the digest answered with text.

        Parameters
        ----------
        population : dict
            The resolver population.
        digest : str
            The digest whose full reference is answered with text.
        """
        super().__init__(population)
        self.digest = digest

    def resolve(self, reference: BlobRef, *, max_bytes: int) -> bytes:
        """Answer the selected reference with text, and any other from files.

        Parameters
        ----------
        reference : BlobRef
            The requested reference.
        max_bytes : int
            The caller's byte bound.

        Returns
        -------
        bytes
            The answer.
        """
        if reference.digest == self.digest:
            return cast(bytes, "text")
        return super().resolve(reference, max_bytes=max_bytes)


def _verify(
    fixture: _Fixture, *, trust: TrustContext | None = None, resolver: _FileResolver | None = None
) -> VerificationReport:
    """Verify the original manifest and evidence with one changed input.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    trust : TrustContext or None
        The trust context; the original one when None.
    resolver : _FileResolver or None
        The resolver; one over the original files when None.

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
        resolver=resolver or _FileResolver(fixture.population),
        limits=fixture.limits,
        policy=_policy(),
        trust=trust or fixture.trust,
    )


def test_a_snapshot_reference_declaring_another_schema_is_refused(fixture: _Fixture) -> None:
    """A current snapshot reference that declares the manifest schema conflicts with its type.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    reference = dataclasses.replace(fixture.trust.current_snapshot_ref, schema_id=_MANIFEST)
    with pytest.raises(InputRefused) as refused:
        _verify(fixture, trust=dataclasses.replace(fixture.trust, current_snapshot_ref=reference))
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (
        "invalid_schema",
        "/trust/current_snapshot_ref",
        "Declared context schema conflicts with its independently selected native type.",
    )


def test_a_current_snapshot_with_an_empty_window_is_refused(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A current snapshot that expires when it is issued is refused at its expiry.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the snapshot file.
    """
    original = fixture.trust.current_snapshot_ref
    snapshot = json.loads(fixture.object_bytes(original.digest))
    data = rfc8785.dumps({**snapshot, "expires_at": snapshot["issued_at"]})
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    path = tmp_path / digest.removeprefix("sha256:")
    path.write_bytes(data)
    population = {**fixture.population, digest + "|" + original.digest_basis: path}
    reference = dataclasses.replace(original, digest=digest, byte_length=str(len(data)))
    with pytest.raises(InputRefused) as refused:
        _verify(
            fixture,
            trust=dataclasses.replace(fixture.trust, current_snapshot_ref=reference),
            resolver=_FileResolver(population),
        )
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (
        "invalid_schema",
        "/expires_at",
        "Snapshot validity interval is not increasing.",
    )


@pytest.mark.parametrize("source", ("payload", "current-snapshot"))
def test_a_resolver_answering_with_text_is_refused(fixture: _Fixture, source: str) -> None:
    """A resolver that answers a full reference with text is a local configuration fault.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    source : str
        The full reference answered with text.
    """
    digest = (
        json.loads(fixture.content)["payload_ref"]["digest"]
        if source == "payload"
        else fixture.trust.current_snapshot_ref.digest
    )
    with pytest.raises(ConfigurationError) as refused:
        _verify(fixture, resolver=_TextFor(dict(fixture.population), digest))
    assert refused.value.reason.pointer == "/resolver"
