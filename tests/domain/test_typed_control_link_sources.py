# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the group certificate an evidence statement names

"""Acquire the group certificate a contract-signed statement names, and refuse what does not hold.

Each case verifies the original manifest with one evidence envelope, signed by the RFC 8032
test 2 key under the contract prefix, whose statement names a changed group certificate that
no trust snapshot lists. The caller's resolver then decides what the certificate digest
yields: bytes of another document are reported as not matching the declared identity, a
certificate whose validity does not increase is reported at its end, and a resolver that
reports another reference unavailable, returns text or returns more bytes than it was allowed
is refused.
"""

import hashlib
import json
from pathlib import Path
from typing import Any, cast

import pytest
import rfc8785
from Crypto.Signature import eddsa
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_group_certificate_authority_sources import _GROUP_PREFIX, _encoded
from tests.domain.test_signed_sealing_sources import (
    _MANIFEST,
    _RFC8032_TEST_2,
    _Fixture,
    _statement,
)
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    BlobRef,
    ConfigurationError,
    InputRefused,
    ReferenceUnavailable,
    VerificationReport,
    verify,
)


def _certificate(fixture: _Fixture, **changes: Any) -> bytes:
    """Return the canonical bytes of the original group certificate with field changes.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    **changes : Any
        Changed fields.

    Returns
    -------
    bytes
        The certificate's bytes.
    """
    digest = _statement(fixture.evidence)["group_certificate_digest"]
    data: bytes = rfc8785.dumps({**json.loads(fixture.object_bytes(digest)), **changes})
    return data


def _digest(data: bytes) -> str:
    """Return the content digest of canonical bytes.

    Parameters
    ----------
    data : bytes
        The bytes.

    Returns
    -------
    str
        Their ``sha256:`` digest.
    """
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _envelope(fixture: _Fixture, certificate_digest: str) -> bytes:
    """Return the original evidence statement naming another certificate, signed again.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    certificate_digest : str
        The certificate digest the statement names.

    Returns
    -------
    bytes
        The contract-signed envelope.
    """
    statement = {**_statement(fixture.evidence), "group_certificate_digest": certificate_digest}
    key = eddsa.import_private_key(bytes.fromhex(_RFC8032_TEST_2))
    signature = eddsa.new(key, "rfc8032").sign(_GROUP_PREFIX + rfc8785.dumps(statement))
    envelope: bytes = rfc8785.dumps({"signature": _encoded(signature), "statement": statement})
    return envelope


class _Answering(_FileResolver):
    """Answer the named certificate digest the caller's own way; full references come from files."""

    def __init__(self, population: dict[str, Path], digest: str, answer: str) -> None:
        """Retain the files, the answered digest and the answer.

        Parameters
        ----------
        population : dict
            The resolver population.
        digest : str
            The certificate digest answered differently.
        answer : str
            ``other-unavailable``, ``text`` or ``over-bound``.
        """
        super().__init__(population)
        self.digest = digest
        self.answer = answer

    def resolve_digest(self, digest: str, *, max_bytes: int) -> bytes:
        """Answer the named certificate digest as configured.

        Every other digest these cases need is already acquired through the trust snapshot, so
        the named certificate is the only digest this resolver is asked for.

        Parameters
        ----------
        digest : str
            The requested digest.
        max_bytes : int
            The caller's byte bound.

        Returns
        -------
        bytes
            The answer.

        Raises
        ------
        ReferenceUnavailable
            For the selected digest under ``other-unavailable``, naming another reference.
        """
        assert digest == self.digest, digest
        if self.answer == "other-unavailable":
            raise ReferenceUnavailable("sha256:" + "2" * 64)
        if self.answer == "text":
            return cast(bytes, "not bytes")
        return b" " * (max_bytes + 1)


def _verify(fixture: _Fixture, envelope: bytes, resolver: _FileResolver) -> VerificationReport:
    """Verify the original manifest with one envelope and the given resolver.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    envelope : bytes
        The evidence envelope.
    resolver : _FileResolver
        The caller's resolver.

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
        resolver=resolver,
        limits=fixture.limits,
        policy=_policy(),
        trust=fixture.trust,
    )


def _reasons(report: VerificationReport) -> set[tuple[str, str | None, str]]:
    """Return each reason's code, pointer and detail.

    Parameters
    ----------
    report : VerificationReport
        The report.

    Returns
    -------
    set of tuple
        The reasons.
    """
    return {(reason.code, reason.pointer, reason.detail) for reason in report.reasons}


def test_bytes_of_another_document_do_not_match_the_named_certificate(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A certificate digest whose resolved bytes are another document is reported as such.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the resolved file.
    """
    named = _digest(_certificate(fixture, serial="2"))
    path = tmp_path / "another-document.json"
    path.write_bytes(_certificate(fixture, serial="3"))
    population = {**fixture.population, named + "|jcs_content": path}
    report = _verify(fixture, _envelope(fixture, named), _FileResolver(population))
    assert (report.authenticity, report.common_eligibility) == ("untrusted", "refused")
    assert (
        "reference_mismatch",
        "/group_certificate_digest",
        "Reference bytes do not match their declared identity.",
    ) in _reasons(report)


def test_a_named_certificate_whose_validity_does_not_increase_is_reported(
    fixture: _Fixture, tmp_path: Path
) -> None:
    """A named certificate valid for an empty interval is reported at its end.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    tmp_path : Path
        Directory for the certificate file.
    """
    start = json.loads(_certificate(fixture))["not_before"]
    data = _certificate(fixture, not_after=start)
    named = _digest(data)
    path = tmp_path / named.removeprefix("sha256:")
    path.write_bytes(data)
    population = {**fixture.population, named + "|jcs_content": path}
    report = _verify(fixture, _envelope(fixture, named), _FileResolver(population))
    assert (report.authenticity, report.common_eligibility) == ("untrusted", "refused")
    assert (
        "invalid_schema",
        "/not_after",
        "Certificate validity interval is not increasing.",
    ) in _reasons(report)


@pytest.mark.parametrize("answer", ("other-unavailable", "text", "over-bound"))
def test_a_resolver_that_breaks_its_contract_is_refused(fixture: _Fixture, answer: str) -> None:
    """A resolver answering the certificate digest outside its contract stops verification.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    answer : str
        How the resolver answers the certificate digest.
    """
    named = _digest(_certificate(fixture, serial="2"))
    resolver = _Answering(dict(fixture.population), named, answer)
    envelope = _envelope(fixture, named)
    if answer == "other-unavailable":
        with pytest.raises(ReferenceUnavailable) as unavailable:
            _verify(fixture, envelope, resolver)
        reference: BlobRef | str = unavailable.value.reference
        assert reference == named
    elif answer == "text":
        with pytest.raises(ConfigurationError) as refused:
            _verify(fixture, envelope, resolver)
        assert refused.value.reason.pointer == "/resolver"
    else:
        with pytest.raises(InputRefused) as limited:
            _verify(fixture, envelope, resolver)
        reason = limited.value.reason
        assert (reason.code, reason.pointer, reason.detail) == (
            "limit_exceeded",
            "/group_certificate_digest",
            "Reference acquisition bound exceeded.",
        )
