# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — signed statements as documents, and the public envelope value

"""Seal a signed statement as a document, refuse a stale scope digest, and detach an envelope.

The original evidence statement and the original root control statement each seal unchanged
through the public ``seal`` under the packaged signed statement schema, and each is refused at
its scope digest once that digest no longer covers its scope. The public ``Envelope`` value
keeps a read-only copy of the statement it is given, so a later change to the caller's mapping
does not reach it.
"""

import json
from types import MappingProxyType
from typing import Any

import pytest
import rfc8785
from tests.domain.test_signed_sealing_sources import _Fixture, _statement
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import Envelope, InputRefused, seal

_STATEMENT = "evidence_manifest_toolkit.signed_statement.v1"


def _source(fixture: _Fixture, kind: str) -> dict[str, Any]:
    """Return the original statement of the evidence or of the snapshot's root control envelope.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    kind : str
        ``evidence`` or ``root-control``.

    Returns
    -------
    dict
        The statement.
    """
    envelope = fixture.evidence if kind == "evidence" else fixture.control("trust_snapshot")
    return _statement(envelope)


def _seal(fixture: _Fixture, statement: dict[str, Any]) -> bytes:
    """Seal one statement as a document, unsigned.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    statement : dict
        The statement.

    Returns
    -------
    bytes
        The sealed canonical content.
    """
    result = seal(
        rfc8785.dumps(statement),
        schema_id=_STATEMENT,
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
    )
    return result.canonical_content


@pytest.mark.parametrize("kind", ("evidence", "root-control"))
def test_an_original_statement_seals_as_a_document(fixture: _Fixture, kind: str) -> None:
    """An original statement seals unchanged under the packaged signed statement schema.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    kind : str
        The statement.
    """
    statement = _source(fixture, kind)
    assert _seal(fixture, statement) == rfc8785.dumps(statement)


@pytest.mark.parametrize("kind", ("evidence", "root-control"))
def test_a_stale_scope_digest_is_refused(fixture: _Fixture, kind: str) -> None:
    """A statement whose scope digest no longer covers its scope is refused at that digest.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    kind : str
        The statement.
    """
    statement = {**_source(fixture, kind), "scope_digest": "sha256:" + "4" * 64}
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, statement)
    reason = refused.value.reason
    assert (reason.code, reason.pointer, reason.detail) == (
        "scope_missing",
        "/scope_digest",
        "Statement scope digest does not match its complete scope.",
    )


def test_an_envelope_keeps_a_detached_read_only_statement(fixture: _Fixture) -> None:
    """An envelope's statement is read-only and does not follow the caller's later change.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    original = _source(fixture, "evidence")
    caller: dict[str, Any] = {
        key: tuple(child) if isinstance(child, list) else child for key, child in original.items()
    }
    signature = json.loads(fixture.evidence)["signature"]
    envelope = Envelope(statement=MappingProxyType(caller), signature=signature)
    caller["purpose"] = "changed"
    assert envelope.signature == signature
    assert envelope.statement["purpose"] == original["purpose"]
    assert list(envelope.statement) == list(original)
    statement: Any = envelope.statement
    with pytest.raises(TypeError):
        statement["purpose"] = "changed"
