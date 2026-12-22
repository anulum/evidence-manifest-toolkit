# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — contracts of the closure, trust state and evidence report

"""Refuse contradictory roots, histories, statements and receipts in the original fixture.

The inputs are the original current verification fixture and the published test keys that
signed it. Each case changes one fact and calls ``verify``, ``seal`` or the documented
operation that receives that fact.
"""

import base64
import json
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

import pytest
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import (
    _CERTIFICATE,
    _MANIFEST,
    _RFC8032_TEST_2,
    _SNAPSHOT,
    _digest,
    _fields,
    _Fixture,
    _PublishedKey,
    _seal,
    _statement,
)
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    BlobRef,
    ConfigurationError,
    InputRefused,
    ReferenceUnavailable,
    Utc,
    canonicalize_json,
    verify,
)
from evidence_manifest_toolkit._bootstrap_policy import parse_bootstrap
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._closure import ClosureRoot, traverse_closure
from evidence_manifest_toolkit._context_sources import ContextSource
from evidence_manifest_toolkit._control_state_validation import control_state_reasons
from evidence_manifest_toolkit._format_sources import (
    FixedSource,
    close_fixed_sources,
    native_format_lookup,
)
from evidence_manifest_toolkit._json import acquire_document
from evidence_manifest_toolkit._policy_source import parse_policy_source
from evidence_manifest_toolkit._protected_certificate_bounds import (
    check_certificate_source_parent_bounds,
)
from evidence_manifest_toolkit._protected_state_history import (
    ProtectedSnapshotSource,
    acquire_protected_snapshot_history,
)
from evidence_manifest_toolkit._registry import validate_registry
from evidence_manifest_toolkit._semantics import subject_semantics
from evidence_manifest_toolkit._signature_provider import initialize_verifier
from evidence_manifest_toolkit._snapshot_history import snapshot_history
from evidence_manifest_toolkit._statements import (
    scope_digest,
    statement_message,
    statement_reasons,
)
from evidence_manifest_toolkit._successor_formats import load_fixed_format
from evidence_manifest_toolkit._temporal_semantics import interval_contains
from evidence_manifest_toolkit._trust_state import select_trust_state

_SUBJECT = "sha256:" + "a" * 64
_WITNESS = "autonomous-evaluation-clock-witness-source-r4"
_STATEMENT = "evidence_manifest_toolkit.signed_statement.v2"


def _reference(data: bytes, schema_id: str | None = None) -> BlobRef:
    """Return the canonical-content reference of JSON bytes.

    Parameters
    ----------
    data : bytes
        Canonical bytes.
    schema_id : str or None
        Advertised schema.

    Returns
    -------
    BlobRef
        The reference.
    """
    return BlobRef(_digest(data), str(len(data)), "application/json", "jcs_content", schema_id)


def _source(data: bytes, fixture: _Fixture) -> ContextSource:
    """Return acquired source bytes without any failure.

    Parameters
    ----------
    data : bytes
        Canonical bytes.
    fixture : _Fixture
        Original library inputs, for its limits.

    Returns
    -------
    ContextSource
        The source.
    """
    document = acquire_document(data, limits=fixture.limits)
    return ContextSource(_reference(data), data, document, None, ())


@pytest.mark.parametrize("case", ("two-formats", "other-bytes", "other-schema"))
def test_a_contradictory_closure_root_is_refused(fixture: _Fixture, case: str) -> None:
    """One root under two formats, with other bytes or under another schema is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The contradiction.
    """
    reference = _reference(b"{}", _MANIFEST)
    roots = {
        "two-formats": (
            ClosureRoot(reference, b"{}", format_name=_WITNESS),
            ClosureRoot(reference, b"{}", format_name=_STATEMENT),
        ),
        "other-bytes": (ClosureRoot(reference, b"[]"),),
        "other-schema": (ClosureRoot(reference, b"{}", _SNAPSHOT),),
    }[case]

    def traverse() -> list[tuple[str, str | None]]:
        """Traverse the roots and return the reasons' codes and subjects."""
        result = traverse_closure(
            roots,
            schemas={},
            resolver=_FileResolver({}),
            budget=ReferenceBudget(fixture.limits),
            requirements=(),
        )
        assert dict(result.documents) == {}
        return [(reason.code, reason.subject_digest) for reason in result.reasons]

    if case == "two-formats":
        with pytest.raises(ConfigurationError) as refused:
            traverse()
        assert refused.value.reason.pointer == "/registry/entries"
    else:
        code = "reference_mismatch" if case == "other-bytes" else "invalid_schema"
        assert traverse() == [(code, reference.digest)]


def test_a_caller_entry_cannot_take_a_fixed_format_name(fixture: _Fixture) -> None:
    """Another binding under a native or private format name is refused, not overridden.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    native = load_fixed_format(_STATEMENT, pointer="/format")
    changed = replace(native, definition=True)
    budget = ReferenceBudget(fixture.limits)
    assert native_format_lookup({_STATEMENT: native}, budget=budget)[_STATEMENT] == native
    with pytest.raises(ConfigurationError) as reserved:
        native_format_lookup({_STATEMENT: changed}, budget=budget)
    assert reserved.value.reason.pointer == "/registry/entries"
    source = FixedSource(_source(b"{}", fixture), native)
    with pytest.raises(ConfigurationError) as shadowed:
        close_fixed_sources(
            (source,), formats={_STATEMENT: changed}, resolver=_FileResolver({}), budget=budget
        )
    assert shadowed.value.reason.pointer == "/registry/entries"


def _snapshot(fixture: _Fixture, **changes: object) -> bytes:
    """Return the original trust snapshot with changed fields.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    **changes : object
        Changed fields.

    Returns
    -------
    bytes
        Canonical bytes.
    """
    original = json.loads(fixture.object_bytes(fixture.trust.current_snapshot_ref.digest))
    return canonicalize_json(
        json.dumps({**original, **changes}).encode("utf-8"), limits=fixture.limits
    )


def test_a_snapshot_history_that_returns_to_itself_is_cyclic(fixture: _Fixture) -> None:
    """A supplied document population can name a predecessor cycle; the walk stops and says so.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    reference = fixture.trust.current_snapshot_ref
    data = _snapshot(fixture, previous_snapshot_ref=dict(reference.to_mapping()))
    history = snapshot_history(
        reference,
        documents={
            (reference.digest, reference.digest_basis, reference.byte_length): acquire_document(
                data, limits=fixture.limits
            )
        },
        accepted_floor="0",
        evaluation_time=Utc(fixture.trust.evaluation_time),
        apply_current_floor=True,
    )
    assert len(history.nodes) == 1
    assert [asdict(reason) for reason in history.reasons] == [
        {
            "code": "cycle_detected",
            "subject_digest": reference.digest,
            "claim_id": None,
            "pointer": None,
            "detail": "Selected snapshot history is cyclic.",
        }
    ]


def test_a_protected_history_that_returns_to_itself_is_cyclic(fixture: _Fixture) -> None:
    """A snapshot that names itself as its predecessor is refused before any read.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    source = _source(b"{}", fixture)
    first = ProtectedSnapshotSource(
        FixedSource(source, load_fixed_format(_STATEMENT, pointer="/format")),
        "authority",
        1,
        Utc("2026-01-01T00:00:00Z"),
        Utc("2026-01-02T00:00:00Z"),
        source.reference,
        (),
    )
    resolver = _FileResolver({})
    with pytest.raises(InputRefused) as refused:
        acquire_protected_snapshot_history(
            first,
            grant_reference=source.reference,
            formats={},
            resolver=resolver,
            budget=ReferenceBudget(fixture.limits),
        )
    assert (refused.value.reason.code, refused.value.reason.pointer) == (
        "cycle_detected",
        "/previous_snapshot_ref",
    )
    assert resolver.calls == []


def test_only_a_certificate_has_parent_bounds(fixture: _Fixture) -> None:
    """A source of another format is refused as a child before its fields are read.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    source = FixedSource(_source(b"{}", fixture), load_fixed_format(_STATEMENT, pointer="/format"))
    with pytest.raises(InputRefused) as refused:
        check_certificate_source_parent_bounds(source, parent=source)
    assert refused.value.reason.pointer == "/parent_authorization_ref"


def test_a_historical_selection_needs_its_archive(fixture: _Fixture) -> None:
    """Without an archived snapshot the historical state is refused, not read as current.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    budget = ReferenceBudget(fixture.limits)
    resolver = _FileResolver(fixture.population)
    schemas = validate_registry(
        fixture.registry, limits=fixture.limits, budget=budget, resolver=resolver
    )
    with pytest.raises(ConfigurationError) as refused:
        select_trust_state(
            replace(fixture.trust, evaluation_mode="historical"),
            registry=fixture.registry,
            schemas=schemas,
            resolver=resolver,
            budget=budget,
            verifier=initialize_verifier(),
        )
    assert refused.value.reason.pointer == "/trust/archived_snapshot_ref"


def test_a_snapshot_that_does_not_accept_the_profile_is_unsupported(fixture: _Fixture) -> None:
    """A node whose accepted profiles omit the installed one is reported at that field.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    trust = fixture.trust
    reference = trust.current_snapshot_ref
    identity = reference.digest, reference.digest_basis, reference.byte_length
    data = _snapshot(fixture, accepted_profile_ids=["another-profile"])
    history = snapshot_history(
        reference,
        documents={identity: acquire_document(data, limits=fixture.limits)},
        accepted_floor="0",
        evaluation_time=Utc(trust.evaluation_time),
        apply_current_floor=True,
    )
    budget = ReferenceBudget(fixture.limits)
    resolver = _FileResolver(fixture.population)
    bootstrap = trust.bootstrap_policy_ref
    reasons = control_state_reasons(
        parse_bootstrap(
            acquire_document(
                resolver.resolve(bootstrap, max_bytes=fixture.limits.max_blob_bytes),
                limits=fixture.limits,
            ),
            reference=bootstrap,
        ),
        bootstrap_reference=bootstrap,
        histories=(history,),
        closure=traverse_closure((), schemas={}, resolver=resolver, budget=budget, requirements=()),
        envelopes=(),
        registry=fixture.registry,
        verifier=initialize_verifier(),
    )
    located = {(reason.code, reason.subject_digest) for reason in reasons}
    assert ("unsupported_profile", reference.digest) in located


@pytest.mark.parametrize("operation", ("bootstrap", "policy"))
def test_a_local_declaration_that_is_no_object_is_refused(
    fixture: _Fixture, operation: str
) -> None:
    """A bootstrap or policy source that holds an array is refused at its root.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    operation : str
        The declaration.
    """
    document = acquire_document(b"[]", limits=fixture.limits)
    with pytest.raises(ConfigurationError) as refused:
        if operation == "bootstrap":
            parse_bootstrap(document, reference=_reference(b"[]"))
        else:
            parse_policy_source(document)
    assert (refused.value.reason.subject_digest, refused.value.reason.pointer) == (
        _digest(b"[]"),
        "",
    )


def test_an_interval_contains_its_start_and_not_its_end() -> None:
    """The interval is half open, and equal instants compare equal in any spelling."""
    start, end = "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"
    assert interval_contains(start, end, "2026-01-01T00:00:00.000Z")
    assert interval_contains(start, end, "2026-01-01T23:59:59.999Z")
    assert not interval_contains(start, end, end)
    assert not interval_contains(start, end, "2025-12-31T23:59:59Z")


def test_a_statement_that_repeats_a_claim_is_refused(fixture: _Fixture) -> None:
    """A repeated claim identity is refused even when the scope digest covers it.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    statement = _statement(fixture.evidence)
    assert statement_reasons(statement, subject=_SUBJECT) == ()
    statement["claim_ids"] = [statement["claim_ids"][0]] * 2
    statement["scope_digest"] = scope_digest(statement)
    (reason,) = statement_reasons(statement, subject=_SUBJECT)
    assert (reason.code, reason.pointer) == ("scope_missing", "/claim_ids")


def test_a_certificate_key_of_another_length_is_refused(fixture: _Fixture) -> None:
    """A canonically encoded public key that is not 32 bytes long is no delegated key.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    budget = ReferenceBudget(fixture.limits)
    schemas = validate_registry(
        fixture.registry,
        limits=fixture.limits,
        budget=budget,
        resolver=_FileResolver(fixture.population),
    )
    digest = _statement(fixture.control("group_certificate"))["content_digest"]
    value = json.loads(fixture.object_bytes(digest))

    def reasons() -> list[tuple[str, str | None]]:
        """Return the certificate's native contradictions."""
        document = acquire_document(json.dumps(value).encode("utf-8"), limits=fixture.limits)
        result = subject_semantics(
            schemas[_CERTIFICATE],
            document,
            subject=_SUBJECT,
            documents={},
            schemas=schemas,
            limits=fixture.limits,
        )
        return [(reason.code, reason.pointer) for reason in result.reasons]

    assert reasons() == []
    value["public_key_base64url"] = "AAAA"
    assert reasons() == [("invalid_delegation", "/public_key_base64url")]


def test_a_certificate_without_its_root_envelope_delegates_nothing(fixture: _Fixture) -> None:
    """The group key signs nothing when the root's signature of its certificate is not supplied.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    signer = _PublishedKey(_RFC8032_TEST_2)
    fields = _fields(fixture.evidence)
    trust = replace(fixture.trust, control_envelopes=(fixture.control("trust_snapshot"),))
    assert _seal(fixture, fixture.content, _MANIFEST, fields, signer) == fixture.evidence
    assert signer.calls == 1
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, fixture.content, _MANIFEST, fields, signer, trust=trust)
    digest = _statement(fixture.control("group_certificate"))["content_digest"]
    assert refused.value.reason.subject_digest == digest
    assert signer.calls == 1


class _LateResolver(_FileResolver):
    """Read original files, one of which becomes available only after its first lookup.

    Parameters
    ----------
    population : dict
        Original population.
    late : str
        Digest of the file that the first lookup does not find.
    """

    def __init__(self, population: dict[str, Path], late: str) -> None:
        """Remember the digest whose first lookup finds nothing.

        Parameters
        ----------
        population : dict
            Original population.
        late : str
            The digest.
        """
        super().__init__(population)
        self._late: str | None = late

    def resolve(self, reference: BlobRef, *, max_bytes: int) -> bytes:
        """Read the original file, unless this is the late file's first lookup.

        Parameters
        ----------
        reference : BlobRef
            The complete reference.
        max_bytes : int
            The read bound.

        Returns
        -------
        bytes
            The original bytes.
        """
        if reference.digest == self._late:
            self._late = None
            raise ReferenceUnavailable(reference)
        return super().resolve(reference, max_bytes=max_bytes)


def test_two_different_observations_of_one_reference_yield_no_report(fixture: _Fixture) -> None:
    """A snapshot verified as content and used as trust must show the same references twice.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    reference = fixture.trust.current_snapshot_ref
    snapshot = fixture.object_bytes(reference.digest)
    registry = json.loads(snapshot)["registry_ref"]["digest"]

    def report(resolver: _FileResolver) -> object:
        """Verify the current snapshot itself as unsigned content."""
        return verify(
            snapshot,
            schema_id=_SNAPSHOT,
            envelopes=(),
            registry=fixture.registry,
            resolver=resolver,
            limits=fixture.limits,
            policy=_policy(),
            trust=fixture.trust,
        )

    assert report(_FileResolver(fixture.population)) is not None
    with pytest.raises(InputRefused) as refused:
        report(_LateResolver(fixture.population, registry))
    assert asdict(refused.value.reason) == {
        "code": "invalid_schema",
        "subject_digest": reference.digest,
        "claim_id": None,
        "pointer": "/registry_ref",
        "detail": "Reference observations conflict.",
    }


def test_a_reproduced_claim_needs_its_own_signature_and_a_signed_record(
    fixture: _Fixture,
) -> None:
    """A receipt for the first claim signs neither the reproduced second claim nor its record.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    value = json.loads(fixture.content)
    first, second = value["claims"]
    record = first["source_refs"][0]
    second.update(
        origin="executed",
        evidence_maturity="validated",
        validation={
            "status": "independently_reproduced",
            "record_ref": record,
            "runner_id": "another-runner",
            "independent_of_producer": True,
        },
    )
    content = canonicalize_json(json.dumps(value).encode("utf-8"), limits=fixture.limits)
    signer = _PublishedKey(_RFC8032_TEST_2)
    statement: dict[str, Any] = {
        **_fields(fixture.evidence, claim_ids=[first["claim_id"]]),
        "content_schema_id": _MANIFEST,
        "content_digest": _digest(content),
        "content_byte_length": str(len(content)),
    }
    statement["scope_digest"] = scope_digest(statement)
    signature = signer.sign(statement_message(statement))
    envelope = canonicalize_json(
        json.dumps(
            {
                "statement": statement,
                "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
            }
        ).encode("utf-8"),
        limits=fixture.limits,
    )
    report = verify(
        content,
        schema_id=_MANIFEST,
        envelopes=(envelope,),
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
        policy=_policy(),
        trust=fixture.trust,
    )
    unsigned = [
        (reason.subject_digest, reason.claim_id, reason.pointer)
        for reason in report.reasons
        if reason.code == "signature_required"
    ]
    assert unsigned == [
        (_digest(content), second["claim_id"], "/claims"),
        (record["digest"], second["claim_id"], None),
    ]
