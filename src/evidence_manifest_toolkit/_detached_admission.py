# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — evidence-core version 3 scoped admission of detached assertions

"""Admit a detached assertion only under exactly the grants an authenticated policy states.

A signature proves which key signed which bytes; it grants no authority. Admission needs at least one complete grant
row of an independently selected policy snapshot that names the signer key, the content's principal, the expected
role and (schema identifier, kind) pair, the statement's purpose and its exact scope, at a trusted time inside the
row's half-open validity, with neither the key nor the row revoked. Rows are never combined, and when several complete
rows remain every one is named, sorted by digest. Role names are opaque; the domain verdict stays with the domain.
"""

import hashlib
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal, cast

import rfc8785

from ._codecs import DECIMAL_PATTERN, decode_bytes
from ._errors import EmtError
from ._json import JsonValue, parse_document, validate_limits
from ._signature_provider import initialise_verifier
from ._statements import PROFILE_ID
from ._statements import key_id as compute_key_id
from ._values import Limits, Utc

STATEMENT_SCHEMA = "evidence_manifest_toolkit.signed_statement.v2"
POLICY_SCHEMA = "evidence_manifest_toolkit.assertion_policy.v1"
RECEIPT_SCHEMA = "evidence_manifest_toolkit.admission_receipt.v1"
SUPPORTED_CLASSES = ("software",)
KNOWN_CLASSES = ("software", "delegated", "unsigned")
PURPOSES = ("evidence", "deployment", "human_review")
_STATEMENT_PREFIX = b"GOTM-EMT-SIGNED-STATEMENT-V2\n"
_RECEIPT_PREFIX = b"GOTM-EMT-ADMISSION-RECEIPT-V1\n"
_KEY_ID = re.compile(r"ed25519:[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_POLICY_MEMBERS = frozenset(
    (
        "schema_id",
        "trust_class",
        "keys",
        "profiles",
        "grants",
        "revoked_keys",
        "revoked_rows",
        "countersigners",
    )
)
_PROFILE_MEMBERS = frozenset(
    ("schema_id", "kind_pointer", "principal_pointer", "axes", "required_axes")
)
_ROW_MEMBERS = frozenset(
    (
        "row_id",
        "principal",
        "key_id",
        "role",
        "kinds",
        "purposes",
        "scope",
        "valid_from",
        "valid_until",
    )
)
_COUNTERSIGNER_MEMBERS = frozenset(("principal", "key_id", "valid_from", "valid_until"))
_STATEMENT_FIELDS = (
    "schema_id",
    "profile_id",
    "canonical_profile",
    "digest_algorithm",
    "content_schema_id",
    "content_digest",
    "content_byte_length",
    "signer_key_id",
    "purpose",
    "signature_context",
    "claim_ids",
    "assertion_kind",
    "assertion_scope",
    "scope_digest",
    "claimed_signed_at",
)
_RECEIPT_FIELDS = (
    "schema_id",
    "assertion_digest",
    "key_id",
    "principal",
    "policy_digest",
    "eligible_row_digests",
    "countersigner",
    "countersigner_key_id",
    "trusted_time",
)

Row = Mapping[str, JsonValue]


@dataclass(frozen=True, slots=True)
class AdmissionExpectation:
    """State, independently of the assertion, what the caller is prepared to admit.

    Attributes
    ----------
    role : str
        Opaque role name the granting row must carry.
    schema_id : str
        Content schema identifier of the assertion.
    kind : str
        Assertion kind within that schema.
    scope : Mapping
        Exact scope (axis to value) the assertion must declare.
    """

    role: str
    schema_id: str
    kind: str
    scope: Mapping[str, str]


@dataclass(frozen=True, slots=True)
class AdmissionDecision:
    """Report one admission decision without a domain verdict.

    Attributes
    ----------
    outcome : str
        ``admitted`` or ``refused``.
    code : str or None
        Refusal code of the first stage that left no candidate; None when admitted.
    pointer : str or None
        JSON Pointer into the input the refusal concerns, when one applies.
    detail : str or None
        Short human-readable reason.
    eligible_row_digests : tuple of str
        Every complete covering row digest, sorted; empty when refused.
    policy_digest : str or None
        Digest of the selected policy snapshot, when it was accepted.
    key_id : str or None
        Signer key identity, when the statement was readable.
    time_source : str or None
        ``clock`` or ``receipt``, when trusted time was established.
    trusted_time : str or None
        The trusted UTC time used, when established.
    stage_counts : tuple of tuple
        Candidate rows remaining after each filter that ran, in order.
    """

    outcome: Literal["admitted", "refused"]
    code: str | None
    pointer: str | None
    detail: str | None
    eligible_row_digests: tuple[str, ...]
    policy_digest: str | None
    key_id: str | None
    time_source: str | None
    trusted_time: str | None
    stage_counts: tuple[tuple[str, int], ...]


class _Refusal(Exception):
    """Carry one ordered refusal out of the funnel."""

    def __init__(self, code: str, pointer: str | None, detail: str) -> None:
        """Record the refusal code, its location and its reason.

        Parameters
        ----------
        code : str
            Refusal code.
        pointer : str or None
            Location in the input.
        detail : str
            Short reason.
        """
        super().__init__(code)
        self.code = code
        self.pointer = pointer
        self.detail = detail


def _sha(raw: bytes) -> str:
    """Return the prefixed SHA-256 identity of raw bytes."""
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def row_digest(row: Row) -> str:
    """Identify one grant row by the SHA-256 of its RFC 8785 serialisation.

    Parameters
    ----------
    row : Mapping
        Complete grant row as it appears in the policy.

    Returns
    -------
    str
        ``sha256:`` and the lowercase hexadecimal digest.
    """
    return _sha(rfc8785.dumps(cast(JsonValue, dict(row))))


def scope_digest_v2(statement: Mapping[str, JsonValue]) -> str:
    """Compute the version 3 scope identity: content, sorted claims, kind and scope.

    Parameters
    ----------
    statement : Mapping
        Complete version 2 statement.

    Returns
    -------
    str
        SHA-256 of the RFC 8785 serialisation of the scope object.
    """
    scope: dict[str, JsonValue] = {
        "content_digest": statement["content_digest"],
        "claim_ids": cast(list[JsonValue], sorted(cast(list[str], statement["claim_ids"]))),
        "assertion_kind": statement["assertion_kind"],
        "assertion_scope": statement["assertion_scope"],
    }
    return _sha(rfc8785.dumps(scope))


def statement_message_v2(statement: Mapping[str, JsonValue]) -> bytes:
    """Return the signed message: the version 2 prefix and the whole canonical statement.

    Parameters
    ----------
    statement : Mapping
        Complete version 2 statement.

    Returns
    -------
    bytes
        Prefix, one line feed and the RFC 8785 statement bytes.
    """
    return _STATEMENT_PREFIX + rfc8785.dumps(cast(JsonValue, dict(statement)))


def receipt_message(receipt: Mapping[str, JsonValue]) -> bytes:
    """Return the countersigned message of an admission receipt.

    Parameters
    ----------
    receipt : Mapping
        Complete receipt body.

    Returns
    -------
    bytes
        Prefix, one line feed and the RFC 8785 receipt bytes.
    """
    return _RECEIPT_PREFIX + rfc8785.dumps(cast(JsonValue, dict(receipt)))


def _text(value: JsonValue, code: str, pointer: str) -> str:
    """Return a non-empty string or refuse."""
    if not isinstance(value, str) or not value:
        raise _Refusal(code, pointer, "Expected a non-empty string.")
    return value


def _texts(value: JsonValue, code: str, pointer: str) -> list[str]:
    """Return a list of distinct non-empty strings or refuse."""
    if not isinstance(value, list):
        raise _Refusal(code, pointer, "Expected a list of strings.")
    items = [_text(item, code, f"{pointer}/{index}") for index, item in enumerate(value)]
    if len(items) != len(set(items)):
        raise _Refusal(code, pointer, "Repeated entries.")
    return items


def _mapping(value: JsonValue, code: str, pointer: str) -> dict[str, JsonValue]:
    """Return an object or refuse."""
    if not isinstance(value, dict):
        raise _Refusal(code, pointer, "Expected an object.")
    return value


def _members(
    value: dict[str, JsonValue], expected: frozenset[str], code: str, pointer: str
) -> None:
    """Refuse an object whose members are not exactly the schema's members."""
    if set(value) != expected:
        raise _Refusal(code, pointer, "Members are not exactly the schema's members.")


def _string_map(value: JsonValue, code: str, pointer: str) -> dict[str, str]:
    """Return an object whose values are all non-empty strings, or refuse."""
    return {k: _text(v, code, f"{pointer}/{k}") for k, v in _mapping(value, code, pointer).items()}


def _utc(value: JsonValue, code: str, pointer: str) -> Utc:
    """Return a validated UTC value or refuse."""
    try:
        return Utc(_text(value, code, pointer))
    except EmtError as error:
        raise _Refusal(code, pointer, "Not a valid UTC time.") from error


def _window(row: Mapping[str, JsonValue], code: str, pointer: str) -> tuple[Utc, Utc]:
    """Return a non-empty half-open validity window or refuse."""
    start = _utc(row.get("valid_from"), code, f"{pointer}/valid_from")
    end = _utc(row.get("valid_until"), code, f"{pointer}/valid_until")
    if start.compare(end) >= 0:
        raise _Refusal(code, pointer, "Validity window is empty.")
    return start, end


def _inside(time: Utc, window: tuple[Utc, Utc]) -> bool:
    """Whether a time lies in a half-open window, compared exactly."""
    return window[0].compare(time) <= 0 and time.compare(window[1]) < 0


def _select_policy(
    policy_json: bytes | None, policy_digest: str, limits: Limits
) -> dict[str, JsonValue]:
    """Accept the policy only when its bytes are the independently selected snapshot (stage 0)."""
    if policy_json is None:
        raise _Refusal("policy_missing", None, "No policy snapshot was selected.")
    if _sha(policy_json) != policy_digest:
        raise _Refusal("policy_invalid", None, "Policy bytes are not the selected snapshot.")
    try:
        policy = _mapping(parse_document(policy_json, limits=limits), "policy_invalid", "")
    except EmtError as error:
        raise _Refusal("policy_invalid", "", "Policy is not strict JSON.") from error
    code = "policy_invalid"
    if policy.get("schema_id") != POLICY_SCHEMA:
        raise _Refusal(code, "/schema_id", "Not an assertion policy.")
    if policy.get("trust_class") not in KNOWN_CLASSES:
        raise _Refusal(code, "/trust_class", "Unknown trust class.")
    _members(policy, _POLICY_MEMBERS, code, "")
    keys = _string_map(policy.get("keys"), code, "/keys")
    verifier = initialise_verifier()
    for identity, encoded in keys.items():
        try:
            raw = decode_bytes(encoded)
        except ValueError as error:
            raise _Refusal(code, f"/keys/{identity}", "Key is not canonical base64url.") from error
        if not verifier.public_key_valid(raw) or compute_key_id(raw) != identity:
            raise _Refusal(code, f"/keys/{identity}", "Key does not match its identity.")
    profiles = policy.get("profiles")
    if not isinstance(profiles, list):
        raise _Refusal(code, "/profiles", "Expected a list.")
    for index, item in enumerate(profiles):
        profile = _mapping(item, code, f"/profiles/{index}")
        _members(profile, _PROFILE_MEMBERS, code, f"/profiles/{index}")
        _text(profile.get("schema_id"), code, f"/profiles/{index}/schema_id")
        for field in ("kind_pointer", "principal_pointer"):
            if not _text(profile.get(field), code, f"/profiles/{index}/{field}").startswith("/"):
                raise _Refusal(
                    code, f"/profiles/{index}/{field}", "Extractor pointer is not absolute."
                )
        axes = _texts(profile.get("axes"), code, f"/profiles/{index}/axes")
        if not set(
            _texts(profile.get("required_axes"), code, f"/profiles/{index}/required_axes")
        ) <= set(axes):
            raise _Refusal(
                code, f"/profiles/{index}/required_axes", "A required axis is not an axis."
            )
    grants = policy.get("grants")
    if not isinstance(grants, list):
        raise _Refusal(code, "/grants", "Expected a list.")
    seen: set[str] = set()
    for index, item in enumerate(grants):
        pointer = f"/grants/{index}"
        row = _mapping(item, code, pointer)
        _members(row, _ROW_MEMBERS, code, pointer)
        row_id = _text(row.get("row_id"), code, f"{pointer}/row_id")
        if row_id in seen:
            raise _Refusal(code, f"{pointer}/row_id", "Duplicate row identity.")
        seen.add(row_id)
        for field in ("principal", "role"):
            _text(row.get(field), code, f"{pointer}/{field}")
        if _text(row.get("key_id"), code, f"{pointer}/key_id") not in keys:
            raise _Refusal(code, f"{pointer}/key_id", "Row names a key the policy does not hold.")
        kinds = row.get("kinds")
        if not isinstance(kinds, list) or not all(
            isinstance(pair, list)
            and len(pair) == 2
            and all(isinstance(p, str) and p for p in pair)
            for pair in kinds
        ):
            raise _Refusal(code, f"{pointer}/kinds", "Expected [schema, kind] pairs.")
        _texts(row.get("purposes"), code, f"{pointer}/purposes")
        _string_map(row.get("scope"), code, f"{pointer}/scope")
        _window(row, code, pointer)
    _texts(policy.get("revoked_keys"), code, "/revoked_keys")
    _texts(policy.get("revoked_rows"), code, "/revoked_rows")
    countersigners = policy.get("countersigners")
    if not isinstance(countersigners, list):
        raise _Refusal(code, "/countersigners", "Expected a list.")
    for index, item in enumerate(countersigners):
        entry = _mapping(item, code, f"/countersigners/{index}")
        _members(entry, _COUNTERSIGNER_MEMBERS, code, f"/countersigners/{index}")
        _text(entry.get("principal"), code, f"/countersigners/{index}/principal")
        if _text(entry.get("key_id"), code, f"/countersigners/{index}/key_id") not in keys:
            raise _Refusal(
                code, f"/countersigners/{index}/key_id", "Countersigner key is not held."
            )
        _window(entry, code, f"/countersigners/{index}")
    return policy


def _read_envelope(
    envelope_json: bytes, limits: Limits, *, body: str, fields: tuple[str, ...], code: str
) -> tuple[dict[str, JsonValue], bytes]:
    """Parse a detached envelope of exactly a body and a 64-byte signature."""
    try:
        envelope = _mapping(parse_document(envelope_json, limits=limits), code, "")
    except EmtError as error:
        raise _Refusal(code, "", "Envelope is not strict JSON.") from error
    if set(envelope) != {body, "signature"}:
        raise _Refusal(code, "", "Envelope must hold exactly its body and a signature.")
    content = _mapping(envelope[body], code, f"/{body}")
    if set(content) != set(fields):
        raise _Refusal(code, f"/{body}", "Body fields are not the declared set.")
    try:
        signature = decode_bytes(_text(envelope["signature"], code, "/signature"))
    except ValueError as error:
        raise _Refusal(code, "/signature", "Signature is not canonical base64url.") from error
    if len(signature) != 64:
        raise _Refusal(code, "/signature", "Signature is not 64 bytes.")
    return content, signature


def _check_statement(statement: dict[str, JsonValue]) -> None:
    """Refuse a statement whose fixed fields or scope digest are wrong (stage 3)."""
    code = "invalid_signature"
    fixed = {
        "schema_id": STATEMENT_SCHEMA,
        "profile_id": PROFILE_ID,
        "canonical_profile": "rfc8785-jcs-v1",
        "digest_algorithm": "sha256",
        "signature_context": "group_statement",
    }
    for field, value in fixed.items():
        if statement[field] != value:
            raise _Refusal(code, f"/statement/{field}", "Fixed statement field has another value.")
    if statement["purpose"] not in PURPOSES:
        raise _Refusal(code, "/statement/purpose", "Unknown purpose.")
    if not _texts(statement["claim_ids"], code, "/statement/claim_ids"):
        raise _Refusal(code, "/statement/claim_ids", "A statement names at least one claim.")
    _string_map(statement["assertion_scope"], code, "/statement/assertion_scope")
    for field in ("content_schema_id", "content_digest", "signer_key_id", "assertion_kind"):
        _text(statement[field], code, f"/statement/{field}")
    for field, form in (
        ("signer_key_id", _KEY_ID),
        ("content_digest", _DIGEST),
        ("scope_digest", _DIGEST),
    ):
        if not isinstance(statement[field], str) or not form.fullmatch(cast(str, statement[field])):
            raise _Refusal(code, f"/statement/{field}", "Identifier is not in its schema form.")
    _utc(statement["claimed_signed_at"], code, "/statement/claimed_signed_at")
    if statement["scope_digest"] != scope_digest_v2(statement):
        raise _Refusal(
            code, "/statement/scope_digest", "Stated scope digest does not match the scope."
        )


def _resolve(document: JsonValue, pointer: str) -> JsonValue:
    """Resolve a non-empty RFC 6901 JSON Pointer; refuse when it does not resolve.

    Stage 0 admits only absolute pointers, so a pointer always names a member below the document root.
    """
    if not pointer.startswith("/"):
        raise _Refusal(  # pragma: no cover
            "kind_unresolved", pointer, "Extractor pointer is not absolute."
        )
    node = document
    for token in pointer[1:].split("/"):
        key = token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and key in node:
            node = node[key]
        elif (
            isinstance(node, list)
            and len(key) <= len(str(len(node)))
            and DECIMAL_PATTERN.fullmatch(key)
            and int(key) < len(node)
        ):
            node = node[int(key)]
        else:
            raise _Refusal(
                "kind_unresolved", pointer, "Extractor pointer does not resolve in the content."
            )
    return node


def _content(
    statement: dict[str, JsonValue],
    content_json: bytes,
    policy: dict[str, JsonValue],
    limits: Limits,
) -> str:
    """Bind the content to the statement and return its stable principal (stage 2)."""
    code = "kind_unresolved"
    if (
        _sha(content_json) != statement["content_digest"]
        or str(len(content_json)) != statement["content_byte_length"]
    ):
        raise _Refusal(code, "/statement/content_digest", "Content is not the signed content.")
    profiles = [
        cast(dict[str, JsonValue], p)
        for p in cast(list[JsonValue], policy["profiles"])
        if cast(dict[str, JsonValue], p)["schema_id"] == statement["content_schema_id"]
    ]
    if len(profiles) != 1:
        raise _Refusal(
            code, "/statement/content_schema_id", "No single assertion profile for this schema."
        )
    profile = profiles[0]
    try:
        document = parse_document(content_json, limits=limits)
    except EmtError as error:
        raise _Refusal(code, "", "Content is not strict JSON.") from error
    kind = _resolve(document, cast(str, profile["kind_pointer"]))
    principal = _resolve(document, cast(str, profile["principal_pointer"]))
    if not isinstance(kind, str) or not isinstance(principal, str) or not principal:
        raise _Refusal(code, "", "Content kind or principal is not a string.")
    if kind != statement["assertion_kind"]:
        raise _Refusal(code, "/statement/assertion_kind", "Signed kind is not the content's kind.")
    scope = statement["assertion_scope"]
    if not isinstance(scope, dict):
        raise _Refusal("invalid_signature", "/statement/assertion_scope", "Scope is not an object.")
    axes = set(cast(list[str], profile["axes"]))
    for axis in sorted(scope):
        if axis not in axes:
            raise _Refusal(
                "scope_axis_unknown",
                f"/statement/assertion_scope/{axis}",
                "Axis is not in the profile.",
            )
    for axis in cast(list[str], profile["required_axes"]):
        if axis not in scope:
            raise _Refusal(
                "scope_axis_missing",
                "/statement/assertion_scope",
                f"Required axis {axis} is missing.",
            )
    return principal


def _keep(
    rows: list[Row],
    keep: Callable[[Row], bool],
    stage: str,
    pointer: str,
    detail: str,
    counts: list[tuple[str, int]],
) -> list[Row]:
    """Filter the candidate rows; refuse with the stage's code when none remains."""
    remaining = [row for row in rows if keep(row)]
    counts.append((stage, len(remaining)))
    if not remaining:
        raise _Refusal(stage, pointer, detail)
    return remaining


def _receipt_time(
    receipt_json: bytes,
    envelope_json: bytes,
    statement: dict[str, JsonValue],
    principal: str,
    policy: dict[str, JsonValue],
    policy_digest: str,
    clock: Utc,
    limits: Limits,
) -> tuple[Utc, list[str]]:
    """Admit a receipt's trusted time; return it with the row digests the receipt binds."""
    code = "trusted_time_unavailable"
    body, signature = _read_envelope(
        receipt_json, limits, body="receipt", fields=_RECEIPT_FIELDS, code=code
    )
    if body["schema_id"] != RECEIPT_SCHEMA:
        raise _Refusal(code, "/receipt/schema_id", "Not an admission receipt.")
    countersigner = _text(body["countersigner"], code, "/receipt/countersigner")
    if countersigner == principal or statement["content_schema_id"] == RECEIPT_SCHEMA:
        raise _Refusal(
            "receipt_recursion", "/receipt/countersigner", "A receipt cannot certify itself."
        )
    bindings = {
        "assertion_digest": _sha(envelope_json),
        "key_id": statement["signer_key_id"],
        "principal": principal,
        "policy_digest": policy_digest,
    }
    for field, value in bindings.items():
        if body[field] != value:
            raise _Refusal(
                code, f"/receipt/{field}", "Receipt binds another assertion, key or snapshot."
            )
    signer_id = _text(body["countersigner_key_id"], code, "/receipt/countersigner_key_id")
    named = [
        cast(dict[str, JsonValue], entry)
        for entry in cast(list[JsonValue], policy["countersigners"])
        if cast(dict[str, JsonValue], entry)["principal"] == countersigner
        and cast(dict[str, JsonValue], entry)["key_id"] == signer_id
    ]
    if not named:
        raise _Refusal(
            code, "/receipt/countersigner", "The policy does not name this countersigner."
        )
    revoked = cast(list[str], policy["revoked_keys"])
    if signer_id in revoked or not any(_inside(clock, _window(entry, code, "")) for entry in named):
        raise _Refusal(
            code,
            "/receipt/countersigner_key_id",
            "The countersigner holds no grant at the qualified clock.",
        )
    keys = cast(dict[str, str], policy["keys"])
    if not initialise_verifier().verify(
        decode_bytes(keys[signer_id]), receipt_message(body), signature
    ):
        raise _Refusal(code, "/signature", "Receipt signature does not verify.")
    trusted = _utc(body["trusted_time"], code, "/receipt/trusted_time")
    if clock.compare(trusted) < 0:
        raise _Refusal(
            "trusted_time_conflict",
            "/receipt/trusted_time",
            "Receipt time is later than the clock.",
        )
    return trusted, _texts(body["eligible_row_digests"], code, "/receipt/eligible_row_digests")


def _decide(
    envelope_json: bytes,
    content_json: bytes,
    policy_json: bytes | None,
    policy_digest: str,
    trust_class: str,
    expected: AdmissionExpectation,
    mode: str,
    clock_time: str | None,
    receipt_json: bytes | None,
    limits: Limits,
    report: dict[str, str | None],
    counts: list[tuple[str, int]],
) -> tuple[str, ...]:
    """Run the selection funnel; return the sorted eligible row digests or raise a refusal."""
    policy = _select_policy(policy_json, policy_digest, limits)
    report["policy_digest"] = policy_digest
    if trust_class not in SUPPORTED_CLASSES:
        raise _Refusal("unsupported_trust_class", None, "Version 3 admits the software class only.")
    if policy["trust_class"] != trust_class:
        raise _Refusal(
            "wrong_trust_class", "/trust_class", "Caller class does not match the policy's class."
        )
    statement, signature = _read_envelope(
        envelope_json, limits, body="statement", fields=_STATEMENT_FIELDS, code="invalid_signature"
    )
    signer = _text(statement["signer_key_id"], "invalid_signature", "/statement/signer_key_id")
    report["key_id"] = signer
    principal = _content(statement, content_json, policy, limits)
    _check_statement(statement)
    keys = cast(dict[str, str], policy["keys"])
    if signer in keys and not initialise_verifier().verify(
        decode_bytes(keys[signer]), statement_message_v2(statement), signature
    ):
        raise _Refusal(
            "invalid_signature",
            "/signature",
            "Signature does not verify over the version 2 message.",
        )
    rows = [cast(Row, row) for row in cast(list[JsonValue], policy["grants"])]
    rows = _keep(
        rows,
        lambda r: r["key_id"] == signer,
        "unknown_key",
        "/statement/signer_key_id",
        "No row names the signer key.",
        counts,
    )
    if signer in cast(list[str], policy["revoked_keys"]):
        raise _Refusal("revoked_key", "/statement/signer_key_id", "The signer key is revoked.")
    revoked_rows = set(cast(list[str], policy["revoked_rows"]))
    rows = _keep(
        rows,
        lambda r: r["row_id"] not in revoked_rows,
        "revoked_row",
        "/statement/signer_key_id",
        "Every row naming the key is revoked.",
        counts,
    )
    rows = _keep(
        rows,
        lambda r: r["principal"] == principal,
        "principal_mismatch",
        "",
        "No row grants the content's principal.",
        counts,
    )
    pair = [statement["content_schema_id"], statement["assertion_kind"]]
    if pair != [expected.schema_id, expected.kind]:
        raise _Refusal(
            "role_kind_mismatch", "/statement/assertion_kind", "Assertion is not the expected kind."
        )
    rows = _keep(
        rows,
        lambda r: r["role"] == expected.role and pair in cast(list[JsonValue], r["kinds"]),
        "role_kind_mismatch",
        "/statement/assertion_kind",
        "No row grants the role for this kind.",
        counts,
    )
    rows = _keep(
        rows,
        lambda r: statement["purpose"] in cast(list[JsonValue], r["purposes"]),
        "purpose_mismatch",
        "/statement/purpose",
        "No row permits the purpose.",
        counts,
    )
    scope = cast(dict[str, JsonValue], statement["assertion_scope"])
    if scope != dict(expected.scope):
        raise _Refusal(
            "scope_mismatch", "/statement/assertion_scope", "Scope is not the expected scope."
        )
    rows = _keep(
        rows,
        lambda r: all(scope.get(k) == v for k, v in cast(dict[str, JsonValue], r["scope"]).items()),
        "scope_mismatch",
        "/statement/assertion_scope",
        "No row grants this scope.",
        counts,
    )
    if clock_time is None:
        raise _Refusal("trusted_time_unavailable", None, "No qualified clock time.")
    clock = _utc(clock_time, "trusted_time_unavailable", "")
    bound: list[str] | None = None
    if mode == "current":
        trusted, source = clock, "clock"
    elif mode == "historical":
        if receipt_json is None:
            raise _Refusal(
                "trusted_time_unavailable", None, "Historical admission needs a receipt."
            )
        trusted, bound = _receipt_time(
            receipt_json, envelope_json, statement, principal, policy, policy_digest, clock, limits
        )
        source = "receipt"
    else:
        raise _Refusal("trusted_time_unavailable", None, "Unknown evaluation mode.")
    report["time_source"], report["trusted_time"] = source, str(trusted)
    claimed = Utc(cast(str, statement["claimed_signed_at"]))
    rows = _keep(
        rows,
        lambda r: (
            _inside(trusted, _window(r, "policy_invalid", ""))
            and _inside(claimed, _window(r, "policy_invalid", ""))
        ),
        "outside_validity",
        "",
        "No row is valid at the trusted and claimed times.",
        counts,
    )
    eligible = tuple(sorted(row_digest(row) for row in rows))
    if bound is not None and tuple(bound) != eligible:
        raise _Refusal(
            "trusted_time_unavailable",
            "/receipt/eligible_row_digests",
            "Receipt binds another set of rows.",
        )
    return eligible


def admit_detached_assertion(
    envelope_json: bytes,
    content_json: bytes,
    *,
    policy_json: bytes | None,
    policy_digest: str,
    trust_class: str,
    expected: AdmissionExpectation,
    mode: str,
    clock_time: str | None,
    receipt_json: bytes | None,
    limits: Limits,
) -> AdmissionDecision:
    """Decide whether a detached assertion is admitted under the selected policy snapshot.

    Parameters
    ----------
    envelope_json : bytes
        Detached envelope: exactly a version 2 statement and its 64-byte signature.
    content_json : bytes
        The signed content bytes.
    policy_json : bytes or None
        The policy snapshot bytes; None when no snapshot was selected.
    policy_digest : str
        Digest the caller selected for the snapshot, independently of the input.
    trust_class : str
        Caller's trust class; version 3 admits ``software`` only.
    expected : AdmissionExpectation
        Role, (schema, kind) and scope the caller is prepared to admit.
    mode : str
        ``current`` (time from the qualified clock) or ``historical`` (time from a receipt).
    clock_time : str or None
        UTC time from the caller's qualified clock.
    receipt_json : bytes or None
        Countersigned admission receipt, for historical mode.
    limits : Limits
        Explicit operation bounds for every JSON document read.

    Returns
    -------
    AdmissionDecision
        Admitted with every complete covering row named, or refused at the first stage that left no candidate.

    Raises
    ------
    ConfigurationError
        A bound is not a positive integer; it is checked before any stage runs.
    """
    validate_limits(limits)
    report: dict[str, str | None] = {
        "policy_digest": None,
        "key_id": None,
        "time_source": None,
        "trusted_time": None,
    }
    counts: list[tuple[str, int]] = []
    try:
        eligible = _decide(
            envelope_json,
            content_json,
            policy_json,
            policy_digest,
            trust_class,
            expected,
            mode,
            clock_time,
            receipt_json,
            limits,
            report,
            counts,
        )
    except _Refusal as refusal:
        return AdmissionDecision(
            "refused",
            refusal.code,
            refusal.pointer,
            refusal.detail,
            (),
            report["policy_digest"],
            report["key_id"],
            report["time_source"],
            report["trusted_time"],
            tuple(counts),
        )
    return AdmissionDecision(
        "admitted",
        None,
        None,
        None,
        eligible,
        report["policy_digest"],
        report["key_id"],
        report["time_source"],
        report["trusted_time"],
        tuple(counts),
    )
