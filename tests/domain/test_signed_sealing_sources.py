# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — signed construction through the public seal operation

"""Exercise signed seal construction, its authority checks and its signer boundary.

The original current verification fixture was signed with two published RFC 8032
section 7.1 test keys: test 1 holds the bootstrap root and test 2 the delegated group
key. PureEd25519 is deterministic, so a correct signed seal of the same content and
fields reproduces each original envelope byte for byte. These keys are public test
vectors, never operational or protected keys.
"""

import dataclasses
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

import pytest
from Crypto.Signature import eddsa
from tests.domain.test_verification_report_sources import (
    _array,
    _bytes,
    _FileResolver,
    _object,
    _registry,
    _text,
)

from evidence_manifest_toolkit import (
    BlobRef,
    ConfigurationError,
    InputRefused,
    Limits,
    Reason,
    ReferenceUnavailable,
    SchemaRegistry,
    SignerUnavailable,
    SigningRequest,
    TrustContext,
    Utc,
    seal,
)

_FIXTURES = Path(__file__).parent / "fixtures/evidence-command-sources"
_COMPUTED = ("content_schema_id", "content_digest", "content_byte_length", "scope_digest")
_MANIFEST = "evidence_manifest_toolkit.manifest.v1"
_SNAPSHOT = "evidence_manifest_toolkit.trust_snapshot.v1"
_CERTIFICATE = "evidence_manifest_toolkit.group_certificate.v1"
_RFC8032_TEST_1 = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
_RFC8032_TEST_2 = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
_UNAVAILABLE = Reason("reference_unavailable", None, None, None, "Required reference unavailable.")


class _PublishedKey:
    """Sign with one published RFC 8032 test key and count every invocation.

    Parameters
    ----------
    vector_hex : str
        The published vector's 32-byte private seed in hexadecimal.
    """

    def __init__(self, vector_hex: str) -> None:
        """Import the published vector and start the invocation count at zero.

        Parameters
        ----------
        vector_hex : str
            The published vector's 32-byte private seed in hexadecimal.
        """
        self._key = eddsa.import_private_key(bytes.fromhex(vector_hex))
        self.calls = 0

    @property
    def public_key(self) -> bytes:
        """Return the vector's raw32 public key."""
        exported = self._key.public_key().export_key(format="raw")
        assert isinstance(exported, bytes)
        return exported

    def sign(self, message: bytes) -> bytes:
        """Sign the complete requested message with PureEd25519.

        Parameters
        ----------
        message : bytes
            Entire prefixed statement message supplied by the seal operation.

        Returns
        -------
        bytes
            The raw64 deterministic signature.
        """
        self.calls += 1
        signature = eddsa.new(self._key, "rfc8032").sign(message)
        assert isinstance(signature, bytes)
        return signature


class _Adapter:
    """Answer with an exact public key and a fixed signing behaviour, counting calls.

    Parameters
    ----------
    public_key : object
        Value the adapter reports as its public key.
    answer : object
        Value returned from ``sign``, or an exception instance raised from it.
    """

    def __init__(self, public_key: object, answer: object) -> None:
        """Keep the configured public key and answer, and start the invocation count at zero.

        Parameters
        ----------
        public_key : object
            Value the adapter reports as its public key.
        answer : object
            Value returned from ``sign``, or an exception instance raised from it.
        """
        self._public_key = public_key
        self._answer = answer
        self.calls = 0

    @property
    def public_key(self) -> bytes:
        """Return the configured public key, which may deliberately be of the wrong type."""
        return cast(bytes, self._public_key)

    def sign(self, message: bytes) -> bytes:
        """Return or raise the configured answer for the requested message.

        Parameters
        ----------
        message : bytes
            Entire prefixed statement message supplied by the seal operation.

        Returns
        -------
        bytes
            The configured answer, which may deliberately be malformed.
        """
        self.calls += 1
        assert isinstance(message, bytes) and message
        if isinstance(self._answer, BaseException):
            raise self._answer
        return cast(bytes, self._answer)


@dataclasses.dataclass(frozen=True)
class _Fixture:
    """Hold the original current fixture's complete library inputs.

    Attributes
    ----------
    registry : SchemaRegistry
        Original pinned registry.
    population : dict
        Resolver key to the original object file.
    limits : Limits
        Original operation limits.
    trust : TrustContext
        Original current trust selection with its two root control envelopes.
    content : bytes
        Original manifest content.
    evidence : bytes
        Original group-signed evidence envelope.
    """

    registry: SchemaRegistry
    population: dict[str, Path]
    limits: Limits
    trust: TrustContext
    content: bytes
    evidence: bytes

    def control(self, purpose: str) -> bytes:
        """Return the original root control envelope of one purpose.

        Parameters
        ----------
        purpose : str
            ``group_certificate`` or ``trust_snapshot``.

        Returns
        -------
        bytes
            The envelope's original bytes.
        """
        return next(
            raw for raw in self.trust.control_envelopes if _statement(raw)["purpose"] == purpose
        )

    def object_bytes(self, digest: object) -> bytes:
        """Return the original JCS content object with the given digest.

        Parameters
        ----------
        digest : object
            The object's ``sha256:`` content digest.

        Returns
        -------
        bytes
            The object's original bytes.
        """
        return self.population[_text(digest) + "|jcs_content"].read_bytes()

    def snapshots(self) -> dict[Path, bytes]:
        """Return every original object file's bytes, to show that nothing is written.

        Returns
        -------
        dict
            Path to its bytes.
        """
        return {path: path.read_bytes() for path in self.population.values()}


@pytest.fixture
def fixture() -> _Fixture:
    """Load the original current verification fixture and check its pinned objects."""
    source = _object(json.loads((_FIXTURES / "verify-current-whole-fixture.json").read_bytes()))
    inputs = _object(source["complete_library_inputs"])
    population: dict[str, Path] = {}
    for key, value in _object(inputs["resolver_input_population"]).items():
        record = _object(value)
        path = _FIXTURES / "objects" / _text(record["sha256"])
        assert hashlib.sha256(path.read_bytes()).hexdigest() == record["sha256"]
        population[key] = path
    local = _object(inputs["trust"])
    assert local["evaluation_mode"] == "current"
    trust = TrustContext(
        BlobRef.from_mapping(_object(local["bootstrap_policy_ref"])),
        BlobRef.from_mapping(_object(local["current_snapshot_ref"])),
        _text(local["accepted_sequence_floor"]),
        "current",
        Utc(local["evaluation_time"]),
        tuple(_bytes(member) for member in _array(local["control_envelopes"])),
        None,
    )
    envelopes = _array(inputs["envelopes"])
    assert len(envelopes) == 1 and _text(inputs["schema_id"]) == _MANIFEST
    return _Fixture(
        _registry(inputs["registry"]),
        population,
        Limits(**cast(dict[str, int], _object(inputs["limits"]))),
        trust,
        _bytes(inputs["content_json"]),
        _bytes(envelopes[0]),
    )


def _statement(envelope: bytes) -> dict[str, Any]:
    """Return the complete statement of one original envelope.

    Parameters
    ----------
    envelope : bytes
        Canonical detached two-field envelope.

    Returns
    -------
    dict
        Its statement mapping.
    """
    return cast(dict[str, Any], json.loads(envelope)["statement"])


def _fields(envelope: bytes, **changes: object) -> dict[str, Any]:
    """Return an envelope's caller fields without the four computed identities.

    Parameters
    ----------
    envelope : bytes
        Original envelope whose statement supplies the fields.
    **changes : object
        Fields to replace or add.

    Returns
    -------
    dict
        The caller fields with the changes applied.
    """
    fields = {key: value for key, value in _statement(envelope).items() if key not in _COMPUTED}
    fields.update(changes)
    return fields


def _seal(
    fixture: _Fixture,
    data: bytes,
    schema_id: str,
    fields: Mapping[str, object],
    signer: object,
    *,
    trust: TrustContext | None = None,
    population: dict[str, Path] | None = None,
) -> bytes | None:
    """Run the public signed seal and return its envelope.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    data : bytes
        Entire content to seal.
    schema_id : str
        Selected content schema.
    fields : Mapping
        Caller statement fields.
    signer : object
        Caller adapter.
    trust : TrustContext or None
        Trust selection; the original one when None.
    population : dict or None
        Resolver population; the original one when None.

    Returns
    -------
    bytes or None
        The sealed envelope.
    """
    result = seal(
        data,
        schema_id=schema_id,
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population if population is None else population),
        limits=fixture.limits,
        signing=SigningRequest(cast(dict[str, Any], fields)),
        signer=cast(Any, signer),
        trust=fixture.trust if trust is None else trust,
    )
    assert result.canonical_content == data
    return result.envelope_json


def _digest(data: bytes) -> str:
    """Return the ``sha256:`` digest of whole bytes.

    Parameters
    ----------
    data : bytes
        Entire content.

    Returns
    -------
    str
        Its typed digest.
    """
    return "sha256:" + hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("purpose", ("evidence", "group_certificate", "trust_snapshot"))
def test_signed_seal_reproduces_each_original_envelope(fixture: _Fixture, purpose: str) -> None:
    """A signed seal of the original content and fields yields the original envelope bytes.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    purpose : str
        The group evidence statement or one of the two root control statements.
    """
    before = fixture.snapshots()
    if purpose == "evidence":
        original, data, schema_id = fixture.evidence, fixture.content, _MANIFEST
        signer = _PublishedKey(_RFC8032_TEST_2)
    else:
        original = fixture.control(purpose)
        data = fixture.object_bytes(_statement(original)["content_digest"])
        schema_id = _CERTIFICATE if purpose == "group_certificate" else _SNAPSHOT
        signer = _PublishedKey(_RFC8032_TEST_1)
    assert _digest(data) == _statement(original)["content_digest"]
    assert _seal(fixture, data, schema_id, _fields(original), signer) == original
    assert signer.calls == 1
    assert fixture.snapshots() == before


@pytest.mark.parametrize("omitted", ("signing", "signer", "trust"))
def test_partial_signed_configuration_is_refused(fixture: _Fixture, omitted: str) -> None:
    """Signing, signer and trust are required together or not at all.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    omitted : str
        The one of the three options left out.
    """
    signer = _PublishedKey(_RFC8032_TEST_2)
    options: dict[str, Any] = {
        "signing": SigningRequest(_fields(fixture.evidence)),
        "signer": signer,
        "trust": fixture.trust,
    }
    options[omitted] = None
    with pytest.raises(ConfigurationError) as refused:
        seal(
            fixture.content,
            schema_id=_MANIFEST,
            registry=fixture.registry,
            resolver=_FileResolver(fixture.population),
            limits=fixture.limits,
            **options,
        )
    assert refused.value.reason.pointer == "/signing"
    assert signer.calls == 0


def test_registry_and_schema_selection_are_required(fixture: _Fixture) -> None:
    """A non-registry object and an empty schema selection are configuration errors.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    resolver = _FileResolver(fixture.population)
    with pytest.raises(ConfigurationError) as registry:
        seal(
            fixture.content,
            schema_id=_MANIFEST,
            registry=cast(Any, object()),
            resolver=resolver,
            limits=fixture.limits,
        )
    assert registry.value.reason.pointer == "/registry"
    with pytest.raises(ConfigurationError) as schema:
        seal(
            fixture.content,
            schema_id="",
            registry=fixture.registry,
            resolver=resolver,
            limits=fixture.limits,
        )
    assert schema.value.reason.pointer == "/schema_id"


@pytest.mark.parametrize(
    ("case", "pointer"),
    (
        ("mapping-instead-of-request", "/signing"),
        ("list-fields", "/signing/statement_fields"),
        ("computed-field-supplied", "/signing/statement_fields"),
        ("impossible-signing-date", "/signing/statement_fields"),
    ),
)
def test_signing_request_shape_is_validated(fixture: _Fixture, case: str, pointer: str) -> None:
    """The caller statement is checked before any content, authority or signer step.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The malformed request.
    pointer : str
        Expected configuration pointer.
    """
    signer = _PublishedKey(_RFC8032_TEST_2)
    signing: object
    if case == "mapping-instead-of-request":
        signing = _fields(fixture.evidence)
    elif case == "list-fields":
        signing = SigningRequest(cast(Any, [_fields(fixture.evidence)]))
    elif case == "computed-field-supplied":
        signing = SigningRequest(
            _fields(fixture.evidence, content_digest=_statement(fixture.evidence)["content_digest"])
        )
    else:
        signing = SigningRequest(
            _fields(fixture.evidence, claimed_signed_at="2026-02-30T00:00:00Z")
        )
    with pytest.raises(ConfigurationError) as refused:
        seal(
            fixture.content,
            schema_id=_MANIFEST,
            registry=fixture.registry,
            resolver=_FileResolver(fixture.population),
            limits=fixture.limits,
            signing=cast(Any, signing),
            signer=signer,
            trust=fixture.trust,
        )
    assert refused.value.reason.pointer == pointer
    assert signer.calls == 0


def test_statement_scope_must_match_the_sealed_content(fixture: _Fixture) -> None:
    """Group scope needs the native manifest and its claims; root purpose needs its control.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    signer = _PublishedKey(_RFC8032_TEST_2)
    snapshot_envelope = fixture.control("trust_snapshot")
    snapshot = fixture.object_bytes(_statement(snapshot_envelope)["content_digest"])
    with pytest.raises(InputRefused) as not_manifest:
        _seal(fixture, snapshot, _SNAPSHOT, _fields(fixture.evidence), signer)
    assert not_manifest.value.reason == Reason(
        "scope_missing",
        _digest(snapshot),
        None,
        "/content_schema_id",
        "Group statements require the complete native manifest.",
    )
    claims = [*_statement(fixture.evidence)["claim_ids"], "claim-not-in-the-content"]
    with pytest.raises(InputRefused) as unknown_claim:
        _seal(
            fixture, fixture.content, _MANIFEST, _fields(fixture.evidence, claim_ids=claims), signer
        )
    assert unknown_claim.value.reason == Reason(
        "scope_missing",
        _digest(fixture.content),
        "claim-not-in-the-content",
        "/claim_ids/" + str(len(claims) - 1),
        "Signed claim scope does not resolve in the complete content.",
    )
    with pytest.raises(InputRefused) as wrong_purpose:
        _seal(
            fixture,
            snapshot,
            _SNAPSHOT,
            _fields(snapshot_envelope, purpose="group_certificate"),
            _PublishedKey(_RFC8032_TEST_1),
        )
    assert wrong_purpose.value.reason == Reason(
        "scope_missing",
        _digest(snapshot),
        None,
        "/purpose",
        "Root purpose does not match the supplied control content.",
    )
    assert signer.calls == 0


@pytest.mark.parametrize(
    "field", ("bootstrap_policy_digest", "signer_key_id", "issuer_root_key_id")
)
def test_root_control_needs_the_pinned_bootstrap_root(fixture: _Fixture, field: str) -> None:
    """A root statement outside the pinned bootstrap root is refused before signing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    field : str
        The statement or content field that names another root.
    """
    signer = _PublishedKey(_RFC8032_TEST_1)
    envelope = fixture.control("trust_snapshot")
    snapshot = fixture.object_bytes(_statement(envelope)["content_digest"])
    other_key = _statement(fixture.evidence)["signer_key_id"]
    fields = _fields(envelope)
    if field == "bootstrap_policy_digest":
        fields[field] = "sha256:" + "1" * 64
    elif field == "signer_key_id":
        fields[field] = other_key
    else:
        value = json.loads(snapshot)
        value[field] = other_key
        snapshot = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, snapshot, _SNAPSHOT, fields, signer)
    assert refused.value.reason == Reason(
        "untrusted_root",
        _digest(snapshot),
        None,
        "/" + field,
        "Requested statement is outside the independently selected current authority.",
    )
    assert signer.calls == 0


@pytest.mark.parametrize("case", ("other-snapshot", "other-signer"))
def test_group_statement_needs_the_current_delegation(fixture: _Fixture, case: str) -> None:
    """A group statement naming another snapshot or another key is refused before signing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The contradicted delegation field.
    """
    signer = _PublishedKey(_RFC8032_TEST_2)
    field = "trust_snapshot_digest" if case == "other-snapshot" else "signer_key_id"
    value = (
        "sha256:" + "2" * 64
        if case == "other-snapshot"
        else _statement(fixture.control("trust_snapshot"))["signer_key_id"]
    )
    with pytest.raises(InputRefused) as refused:
        _seal(
            fixture, fixture.content, _MANIFEST, _fields(fixture.evidence, **{field: value}), signer
        )
    assert refused.value.reason == Reason(
        "invalid_delegation",
        _digest(fixture.content),
        None,
        "/" + field,
        "Requested statement is outside the independently selected current authority.",
    )
    assert signer.calls == 0


def test_group_certificate_reference_must_name_a_present_certificate(fixture: _Fixture) -> None:
    """An absent certificate is unavailable; another control document is a refused shape.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    signer = _PublishedKey(_RFC8032_TEST_2)
    snapshot_digest = _statement(fixture.control("trust_snapshot"))["content_digest"]
    with pytest.raises(ReferenceUnavailable) as absent:
        _seal(
            fixture,
            fixture.content,
            _MANIFEST,
            _fields(fixture.evidence, group_certificate_digest="sha256:" + "0" * 64),
            signer,
        )
    assert absent.value.reason == _UNAVAILABLE
    with pytest.raises(InputRefused) as snapshot:
        _seal(
            fixture,
            fixture.content,
            _MANIFEST,
            _fields(fixture.evidence, group_certificate_digest=snapshot_digest),
            signer,
        )
    assert snapshot.value.reason == Reason(
        "invalid_schema",
        _digest(fixture.content),
        None,
        "/group_certificate_digest",
        "Reference metadata conflicts.",
    )
    bootstrap = fixture.trust.bootstrap_policy_ref.digest
    with pytest.raises(InputRefused) as policy:
        _seal(
            fixture,
            fixture.content,
            _MANIFEST,
            _fields(fixture.evidence, group_certificate_digest=bootstrap),
            signer,
        )
    assert policy.value.reason == Reason(
        "invalid_schema", bootstrap, None, "", "Native control shape is invalid."
    )
    assert signer.calls == 0


def test_signed_seal_requires_the_current_trust_state(fixture: _Fixture) -> None:
    """A snapshot below the accepted floor or an unreadable snapshot stops signing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    signer = _PublishedKey(_RFC8032_TEST_2)
    fields = _fields(fixture.evidence)
    with pytest.raises(InputRefused) as rollback:
        _seal(
            fixture,
            fixture.content,
            _MANIFEST,
            fields,
            signer,
            trust=dataclasses.replace(fixture.trust, accepted_sequence_floor="2"),
        )
    assert rollback.value.reason == Reason(
        "snapshot_rollback",
        fixture.trust.current_snapshot_ref.digest,
        None,
        "/sequence",
        "The supplied snapshot is below the accepted sequence floor.",
    )
    missing = {
        key: path
        for key, path in fixture.population.items()
        if not key.startswith(fixture.trust.current_snapshot_ref.digest + "|")
    }
    digest = fixture.trust.current_snapshot_ref.digest
    assert set(fixture.population) - set(missing) == {
        digest + "|raw_bytes",
        digest + "|jcs_content",
    }
    with pytest.raises(ReferenceUnavailable) as unreadable:
        _seal(fixture, fixture.content, _MANIFEST, fields, signer, population=missing)
    assert unreadable.value.reason == _UNAVAILABLE
    assert signer.calls == 0


@pytest.mark.parametrize(
    "case",
    (
        "other-public-key",
        "public-key-not-bytes",
        "short-signature",
        "signature-not-bytes",
        "adapter-failure",
        "signature-does-not-verify",
    ),
)
def test_signer_response_is_checked_before_any_envelope(fixture: _Fixture, case: str) -> None:
    """Every wrong adapter answer is the fixed signer refusal, with no unsigned output.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The adapter fault.
    """
    group_key = _PublishedKey(_RFC8032_TEST_2).public_key
    answers: dict[str, tuple[object, object]] = {
        "other-public-key": (_PublishedKey(_RFC8032_TEST_1).public_key, bytes(64)),
        "public-key-not-bytes": (group_key.hex(), bytes(64)),
        "short-signature": (group_key, bytes(63)),
        "signature-not-bytes": (group_key, "0" * 64),
        "adapter-failure": (group_key, RuntimeError("private adapter detail")),
        "signature-does-not-verify": (group_key, bytes(64)),
    }
    adapter = _Adapter(*answers[case])
    with pytest.raises(SignerUnavailable) as refused:
        _seal(fixture, fixture.content, _MANIFEST, _fields(fixture.evidence), adapter)
    assert refused.value.reason == Reason(
        "signer_unavailable",
        _digest(fixture.content),
        None,
        None,
        "The required signer did not supply a verified response for the exact requested message.",
    )
    assert "private adapter detail" not in str(refused.value)
    assert adapter.calls == (0 if case in {"other-public-key", "public-key-not-bytes"} else 1)


def test_typed_operation_error_from_the_adapter_keeps_its_classification(
    fixture: _Fixture,
) -> None:
    """A typed refusal raised by the adapter is not re-labelled as a signer failure.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    raised = InputRefused(
        Reason("invalid_delegation", None, None, None, "Adapter refused the request.")
    )
    adapter = _Adapter(_PublishedKey(_RFC8032_TEST_2).public_key, raised)
    with pytest.raises(InputRefused) as refused:
        _seal(fixture, fixture.content, _MANIFEST, _fields(fixture.evidence), adapter)
    assert refused.value is raised
    assert adapter.calls == 1
