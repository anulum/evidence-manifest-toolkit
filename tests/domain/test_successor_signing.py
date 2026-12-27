# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — V2 signing requests, statements and signer responses

"""Construct, sign and reparse complete V2 statements with a published test key.

The content is the original manifest of the current verification fixture. The signer holds
the published RFC 8032 section 7.1 test 2 key. These operations bind a request to its whole
content and check the signer's exact response; they decide nothing about authority.
"""

import json
from collections.abc import Callable
from dataclasses import asdict, replace
from functools import partial
from typing import Any, cast

import pytest
from tests.domain.test_signed_sealing_sources import (
    _CERTIFICATE,
    _MANIFEST,
    _RFC8032_TEST_1,
    _RFC8032_TEST_2,
    _Adapter,
    _Fixture,
    _PublishedKey,
    _statement,
)
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    ConfigurationError,
    InputRefused,
    Reason,
    SignerUnavailable,
    SigningRequest,
    canonicalize_json,
)
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._content import CompleteContent, prepare_content
from evidence_manifest_toolkit._registry import validate_registry
from evidence_manifest_toolkit._signature_provider import initialise_verifier
from evidence_manifest_toolkit._statements import key_id
from evidence_manifest_toolkit._successor_envelopes import (
    SuccessorSignatureContext,
    SuccessorStatement,
    parse_successor_envelope,
)
from evidence_manifest_toolkit._successor_signatures import (
    sign_successor_statement,
    verify_successor_signature,
)
from evidence_manifest_toolkit._successor_signing_request import (
    construct_successor_statement,
    validate_successor_signing_request,
)

_FIELDS = "/signing/statement_fields"
_REFERENCE = {
    "digest": "sha256:" + "a" * 64,
    "byte_length": "1",
    "media_type": "application/json",
    "digest_basis": "jcs_content",
}


def _content(fixture: _Fixture, data: bytes, schema_id: str) -> CompleteContent:
    """Prepare whole original content as the seal operation does.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    data : bytes
        The content.
    schema_id : str
        Its schema.

    Returns
    -------
    CompleteContent
        The content with its claims and closure.
    """
    budget = ReferenceBudget(fixture.limits)
    resolver = _FileResolver(fixture.population)
    schemas = validate_registry(
        fixture.registry, limits=fixture.limits, budget=budget, resolver=resolver
    )
    content = prepare_content(
        data,
        schema_id=schema_id,
        schemas=schemas,
        resolver=resolver,
        budget=budget,
        requirements=(),
    )
    assert content.reasons == ()
    return content


def _fields(fixture: _Fixture, **changes: object) -> dict[str, Any]:
    """Return the thirteen caller fields of an ordinary V2 statement.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs, whose signed claims the statement repeats.
    **changes : object
        Changed fields.

    Returns
    -------
    dict
        The fields.
    """
    return {
        "schema_id": "evidence_manifest_toolkit.signed_statement.v2",
        "profile_id": "evidence_manifest_toolkit.jcs_sha256_ed25519.authority_v2",
        "canonical_profile": "rfc8785-jcs-v1",
        "digest_algorithm": "sha256",
        "signer_key_id": key_id(_PublishedKey(_RFC8032_TEST_2).public_key),
        "purpose": "evidence",
        "signature_context": "ordinary_statement",
        "authorizing_state_ref": _REFERENCE,
        "authorization_ref": _REFERENCE,
        "scope_ref": _REFERENCE,
        "snapshot_ref": _REFERENCE,
        "claim_ids": sorted(_statement(fixture.evidence)["claim_ids"]),
        "claimed_signed_at": "2026-06-01T00:00:00Z",
        **changes,
    }


def _construct(
    fixture: _Fixture,
    fields: dict[str, Any],
    *,
    context: SuccessorSignatureContext = "ordinary_statement",
    content: CompleteContent | None = None,
) -> SuccessorStatement:
    """Validate the request fields and bind them to whole content.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    fields : dict
        Caller fields.
    context : str
        The owning operation.
    content : CompleteContent or None
        The content; the original manifest when None.

    Returns
    -------
    SuccessorStatement
        The complete statement.
    """
    budget = ReferenceBudget(fixture.limits)
    return construct_successor_statement(
        validate_successor_signing_request(SigningRequest(fields), budget=budget),
        content=content or _content(fixture, fixture.content, _MANIFEST),
        context=context,
        budget=budget,
    )


def _sign(fixture: _Fixture, signer: object, *, expected: bytes | None = None) -> bytes:
    """Sign the original manifest's statement with the given adapter.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    signer : object
        Caller adapter.
    expected : bytes or None
        The eligible public key; the statement's own signer when None.

    Returns
    -------
    bytes
        The envelope.
    """
    return sign_successor_statement(
        _construct(fixture, _fields(fixture)),
        signer=cast(Any, signer),
        expected_public_key=expected or _PublishedKey(_RFC8032_TEST_2).public_key,
        verifier=initialise_verifier(),
        budget=ReferenceBudget(fixture.limits),
    )


def _refused(operation: Callable[[], object], expected: Reason) -> None:
    """Require an input refusal with exactly the expected reason.

    Parameters
    ----------
    operation : callable
        The refused operation.
    expected : Reason
        Its reason.
    """
    with pytest.raises(InputRefused) as refused:
        operation()
    assert asdict(refused.value.reason) == asdict(expected)


def test_a_complete_request_is_bound_signed_and_reparsed(fixture: _Fixture) -> None:
    """The envelope holds the caller's fields, the content's identity and one signature.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    signer = _PublishedKey(_RFC8032_TEST_2)
    envelope = _sign(fixture, signer)
    assert signer.calls == 1
    assert canonicalize_json(envelope, limits=fixture.limits) == envelope
    reference = _content(fixture, fixture.content, _MANIFEST).content_ref
    assert json.loads(envelope)["statement"] == {
        **_fields(fixture),
        "content_schema_id": _MANIFEST,
        "content_digest": reference.digest,
        "content_byte_length": reference.byte_length,
    }
    parsed = parse_successor_envelope(
        envelope, context="ordinary_statement", budget=ReferenceBudget(fixture.limits)
    )
    assert parsed.statement.message == b"GOTM-EMT-AUTHORITY-V2\x00" + (
        parsed.statement.canonical_bytes
    )
    verifier = initialise_verifier()
    other = _PublishedKey(_RFC8032_TEST_1).public_key
    assert verify_successor_signature(parsed, public_key=signer.public_key, verifier=verifier)
    assert not verify_successor_signature(parsed, public_key=other, verifier=verifier)


@pytest.mark.parametrize(
    ("changes", "pointer"),
    (
        ({"content_digest": "sha256:" + "a" * 64}, _FIELDS),
        ({"purpose": "issue_snapshot"}, _FIELDS + "/purpose"),
        ({"signer_key_id": "ed25519:" + "a" * 64 + "\n"}, _FIELDS + "/signer_key_id"),
        (
            {"scope_ref": {**_REFERENCE, "digest": _REFERENCE["digest"] + "\n"}},
            _FIELDS + "/scope_ref/digest",
        ),
        ({"claimed_signed_at": "2026-06-01T23:59:60Z"}, _FIELDS + "/claimed_signed_at"),
        ({"claim_ids": ["\ud800"]}, _FIELDS),
        ({"claim_ids": ["b", "a"]}, _FIELDS + "/claim_ids"),
    ),
    ids=(
        "computed-field",
        "purpose-of-another-context",
        "key-line-feed",
        "reference-line-feed",
        "no-such-leap-second",
        "lone-surrogate",
        "claims-out-of-order",
    ),
)
def test_an_invalid_request_is_a_configuration_error(
    fixture: _Fixture, changes: dict[str, object], pointer: str
) -> None:
    """Every invalid caller field is refused at its own position before any content is read.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    changes : dict
        The invalid field.
    pointer : str
        Expected position.
    """
    with pytest.raises(ConfigurationError) as refused:
        _construct(fixture, _fields(fixture, **changes))
    assert (refused.value.reason.code, refused.value.reason.pointer) == (
        "configuration_error",
        pointer,
    )


def test_a_request_beyond_the_document_limit_is_a_configuration_error(fixture: _Fixture) -> None:
    """Fields longer than the largest admitted document are refused as a whole.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    limits = replace(fixture.limits, max_json_bytes=40000)
    for length, admitted in ((30000, True), (40000, False)):
        request = SigningRequest(_fields(fixture, claim_ids=["c" * length]))
        budget = ReferenceBudget(limits)
        if admitted:
            assert validate_successor_signing_request(request, budget=budget)
            continue
        with pytest.raises(ConfigurationError) as refused:
            validate_successor_signing_request(request, budget=budget)
        assert refused.value.reason.pointer == _FIELDS


@pytest.mark.parametrize(
    ("request_value", "pointer"),
    ((None, "/signing"), (SigningRequest(cast(Any, ("fields",))), _FIELDS)),
    ids=("no-request", "fields-not-a-mapping"),
)
def test_a_request_of_another_type_is_a_configuration_error(
    fixture: _Fixture, request_value: object, pointer: str
) -> None:
    """A value that is no request, or a request without a mapping of fields, is refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    request_value : object
        The supplied value.
    pointer : str
        Expected position.
    """
    with pytest.raises(ConfigurationError) as refused:
        validate_successor_signing_request(
            cast(Any, request_value), budget=ReferenceBudget(fixture.limits)
        )
    assert refused.value.reason.pointer == pointer


def test_an_ordinary_statement_needs_a_manifest_that_holds_its_claims(fixture: _Fixture) -> None:
    """Content that is no manifest, and a claim the manifest does not hold, are refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    certificate = _content(
        fixture,
        fixture.object_bytes(_statement(fixture.control("group_certificate"))["content_digest"]),
        _CERTIFICATE,
    )
    _refused(
        lambda: _construct(fixture, _fields(fixture), content=certificate),
        Reason(
            "scope_missing",
            certificate.content_ref.digest,
            None,
            "/content_schema_id",
            "Ordinary statements require the complete native manifest.",
        ),
    )
    manifest = _content(fixture, fixture.content, _MANIFEST)
    known = _fields(fixture)["claim_ids"]
    _refused(
        lambda: _construct(fixture, _fields(fixture, claim_ids=[*known, "\uffff"])),
        Reason(
            "scope_missing",
            manifest.content_ref.digest,
            "\uffff",
            "/claim_ids/" + str(len(known)),
            "Signed claim scope does not resolve in the complete content.",
        ),
    )


def test_a_statement_is_bound_to_its_own_operation(fixture: _Fixture) -> None:
    """An ordinary request on the control route, and a control over a manifest, are refused.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    digest = _content(fixture, fixture.content, _MANIFEST).content_ref.digest
    _refused(
        lambda: _construct(fixture, _fields(fixture), context="authority_control"),
        Reason(
            "invalid_schema",
            digest,
            None,
            "/signature_context",
            "Native statement context conflicts with its independently selected route.",
        ),
    )
    control = _fields(
        fixture,
        signature_context="authority_control",
        purpose="issue_snapshot",
        snapshot_ref=None,
        claim_ids=[],
    )
    _refused(
        lambda: _construct(fixture, control, context="authority_control"),
        Reason(
            "invalid_schema",
            digest,
            None,
            "/content_schema_id",
            "Input violates its selected schema.",
        ),
    )


@pytest.mark.parametrize(
    ("change", "code", "pointer"),
    (
        (lambda envelope: envelope.pop("signature"), "invalid_schema", ""),
        (lambda envelope: envelope.update(signature=1), "invalid_signature", "/signature"),
        (lambda envelope: envelope.update(signature="AA"), "invalid_signature", "/signature"),
        (
            lambda envelope: envelope["statement"].update(content_byte_length="1\n"),
            "invalid_schema",
            "/statement/content_byte_length",
        ),
        (
            lambda envelope: envelope["statement"].update(claim_ids=["b", "a"]),
            "scope_missing",
            "/statement/claim_ids",
        ),
        (
            lambda envelope: envelope["statement"].update(content_schema_id=_CERTIFICATE),
            "scope_missing",
            "/statement/content_schema_id",
        ),
    ),
    ids=(
        "no-signature",
        "signature-not-text",
        "short-signature",
        "length-line-feed",
        "claims-out-of-order",
        "no-manifest",
    ),
)
def test_a_changed_envelope_is_refused_where_it_was_changed(
    fixture: _Fixture, change: Callable[[dict[str, Any]], object], code: str, pointer: str
) -> None:
    """Each change to a genuine envelope is refused at its own position.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    change : callable
        The change.
    code, pointer : str
        Expected refusal.
    """
    envelope = json.loads(_sign(fixture, _PublishedKey(_RFC8032_TEST_2)))
    change(envelope)
    with pytest.raises(InputRefused) as refused:
        parse_successor_envelope(
            json.dumps(envelope).encode("utf-8"),
            context="ordinary_statement",
            budget=ReferenceBudget(fixture.limits),
        )
    assert (refused.value.reason.code, refused.value.reason.pointer) == (code, pointer)


def test_a_key_the_statement_does_not_name_is_never_used(fixture: _Fixture) -> None:
    """Another eligible key, or one that is no point, is refused before the signer is called.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    digest = _content(fixture, fixture.content, _MANIFEST).content_ref.digest
    signer = _PublishedKey(_RFC8032_TEST_2)
    for expected in (_PublishedKey(_RFC8032_TEST_1).public_key, bytes(31)):
        _refused(
            partial(_sign, fixture, signer, expected=expected),
            Reason(
                "invalid_signature",
                digest,
                None,
                "/signer_key_id",
                "Native signer identity does not match the selected authorisation.",
            ),
        )
    assert signer.calls == 0


@pytest.mark.parametrize(
    ("own_key", "answer", "calls"),
    (
        (False, bytes(64), 0),
        (True, bytes(63), 1),
        (True, "0" * 64, 1),
        (True, RuntimeError("private adapter detail"), 1),
        (True, bytes(64), 1),
    ),
    ids=("other-key", "short", "not-bytes", "adapter-failure", "does-not-verify"),
)
def test_a_wrong_signer_response_yields_no_envelope(
    fixture: _Fixture, own_key: bool, answer: object, calls: int
) -> None:
    """Every wrong adapter answer is the one signer refusal, without the adapter's text.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    own_key : bool
        Whether the adapter reports the statement's own key.
    answer : object
        The adapter's answer.
    calls : int
        Expected number of signing calls.
    """
    vector = _RFC8032_TEST_2 if own_key else _RFC8032_TEST_1
    adapter = _Adapter(_PublishedKey(vector).public_key, answer)
    with pytest.raises(SignerUnavailable) as refused:
        _sign(fixture, adapter)
    assert asdict(refused.value.reason) == {
        "code": "signer_unavailable",
        "subject_digest": _content(fixture, fixture.content, _MANIFEST).content_ref.digest,
        "claim_id": None,
        "pointer": None,
        "detail": (
            "The required signer did not supply a verified response for the exact requested "
            "message."
        ),
    }
    assert "private adapter detail" not in str(refused.value)
    assert adapter.calls == calls


def test_a_typed_refusal_from_the_adapter_is_kept(fixture: _Fixture) -> None:
    """A typed error the adapter raises is not relabelled as a signer failure.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    raised = InputRefused(Reason("invalid_delegation", None, None, None, "Adapter refused."))
    adapter = _Adapter(_PublishedKey(_RFC8032_TEST_2).public_key, raised)
    with pytest.raises(InputRefused) as refused:
        _sign(fixture, adapter)
    assert refused.value is raised
