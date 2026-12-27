# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — evidence-core version 3 scoped admission of detached assertions

"""Admit a detached assertion only under exactly the grants an authenticated policy states.

Every envelope, receipt and policy here is built from real Ed25519 keys with fixed seeds. Messages, scope digests and
row digests are computed by this module from the contract text, not by the implementation under test, so the tests
pin the wire format as well as the decision.
"""

import base64
import copy
import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from Crypto.Signature import eddsa
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from tests.conftest import CHILD_SECONDS
from tests.domain.test_signature_provider_sources import _without_provider

from evidence_manifest_toolkit import (
    AdmissionDecision,
    AdmissionExpectation,
    ConfigurationError,
    Limits,
    admit_detached_assertion,
)

_LIMITS = Limits(
    max_json_bytes=2_000_000,
    max_blob_bytes=2_000_000,
    max_total_reference_bytes=16_777_216,
    max_reference_count=1024,
    max_graph_depth=64,
    max_json_depth=64,
)
_STATEMENT_PREFIX = b"GOTM-EMT-SIGNED-STATEMENT-V2\n"
_RECEIPT_PREFIX = b"GOTM-EMT-ADMISSION-RECEIPT-V1\n"
_SCHEMA = "example.observer_record.v1"


def _key(seed: int) -> tuple[Any, str, str]:
    """Return a private key, its key identity and its unpadded base64url public key."""
    private = eddsa.import_private_key(bytes([seed]) * 32)
    public = private.public_key().export_key(format="raw")
    return private, "ed25519:" + hashlib.sha256(public).hexdigest(), _b64(public)


def _b64(raw: bytes) -> str:
    """Encode raw bytes as unpadded base64url."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _sha(raw: bytes) -> str:
    """Return the prefixed SHA-256 identity of raw bytes."""
    return "sha256:" + hashlib.sha256(raw).hexdigest()


PLANNER, PLANNER_ID, PLANNER_PUB = _key(1)
OTHER, OTHER_ID, OTHER_PUB = _key(2)
COUNTER, COUNTER_ID, COUNTER_PUB = _key(3)


def _content(kind: str = "proposal", issuer: str = "planner-1") -> bytes:
    """Return canonical bytes shaped like an observer record."""
    return rfc8785.dumps({"kind": kind, "issuer_id": issuer, "plan": "plan-7"})


def _statement(content: bytes, **override: Any) -> dict[str, Any]:
    """Build a version 2 statement, computing its scope digest from the contract text."""
    statement: dict[str, Any] = {
        "schema_id": "evidence_manifest_toolkit.signed_statement.v2",
        "profile_id": "evidence_manifest_toolkit.jcs_sha256_ed25519.v1",
        "canonical_profile": "rfc8785-jcs-v1",
        "digest_algorithm": "sha256",
        "content_schema_id": _SCHEMA,
        "content_digest": _sha(content),
        "content_byte_length": str(len(content)),
        "signer_key_id": PLANNER_ID,
        "purpose": "evidence",
        "signature_context": "group_statement",
        "claim_ids": ["claim-1"],
        "assertion_kind": "proposal",
        "assertion_scope": {"calibration_snapshot": "snap-3", "device_revision": "rev-A"},
        "claimed_signed_at": "2026-12-03T12:00:00Z",
    }
    statement.update(override)
    scope = {
        "content_digest": statement["content_digest"],
        "claim_ids": sorted(statement["claim_ids"]),
        "assertion_kind": statement["assertion_kind"],
        "assertion_scope": statement["assertion_scope"],
    }
    statement.setdefault("scope_digest", _sha(rfc8785.dumps(scope)))
    return statement


def _envelope(
    statement: dict[str, Any], key: Any = PLANNER, prefix: bytes = _STATEMENT_PREFIX
) -> bytes:
    """Sign a statement with a real key and return the detached envelope bytes."""
    signature = eddsa.new(key, "rfc8032").sign(prefix + rfc8785.dumps(statement))
    return rfc8785.dumps({"statement": statement, "signature": _b64(signature)})


def _row(row_id: str, **override: Any) -> dict[str, Any]:
    """Return a grant row for the planner, valid through December 2026."""
    row: dict[str, Any] = {
        "row_id": row_id,
        "principal": "planner-1",
        "key_id": PLANNER_ID,
        "role": "planner",
        "kinds": [[_SCHEMA, "proposal"]],
        "purposes": ["evidence"],
        "scope": {"calibration_snapshot": "snap-3", "device_revision": "rev-A"},
        "valid_from": "2026-12-01T00:00:00Z",
        "valid_until": "2026-12-31T00:00:00Z",
    }
    row.update(override)
    return row


def _policy(rows: list[dict[str, Any]], **override: Any) -> dict[str, Any]:
    """Return a software-class policy snapshot holding the given rows."""
    policy: dict[str, Any] = {
        "schema_id": "evidence_manifest_toolkit.assertion_policy.v1",
        "trust_class": "software",
        "keys": {PLANNER_ID: PLANNER_PUB, OTHER_ID: OTHER_PUB, COUNTER_ID: COUNTER_PUB},
        "profiles": [
            {
                "schema_id": _SCHEMA,
                "kind_pointer": "/kind",
                "principal_pointer": "/issuer_id",
                "axes": ["calibration_snapshot", "device_revision"],
                "required_axes": ["calibration_snapshot", "device_revision"],
            }
        ],
        "grants": copy.deepcopy(rows),
        "revoked_keys": [],
        "revoked_rows": [],
        "countersigners": [
            {
                "principal": "admission-desk",
                "key_id": COUNTER_ID,
                "valid_from": "2026-12-01T00:00:00Z",
                "valid_until": "2026-12-31T00:00:00Z",
            }
        ],
    }
    policy.update(override)
    return policy


def _row_digest(row: dict[str, Any]) -> str:
    """Identify a row by the SHA-256 of its canonical serialisation."""
    return _sha(rfc8785.dumps(row))


EXPECTED = AdmissionExpectation(
    role="planner",
    schema_id=_SCHEMA,
    kind="proposal",
    scope={"calibration_snapshot": "snap-3", "device_revision": "rev-A"},
)


def _admit(
    envelope: bytes,
    content: bytes,
    policy: dict[str, Any] | None,
    *,
    trust_class: str = "software",
    expected: AdmissionExpectation = EXPECTED,
    mode: str = "current",
    clock_time: str | None = "2026-12-03T12:00:00Z",
    receipt: bytes | None = None,
    digest: str | None = None,
) -> AdmissionDecision:
    """Call the admission operation with the defaults of a current-mode software caller."""
    policy_bytes = None if policy is None else rfc8785.dumps(policy)
    selected = (
        digest
        if digest is not None
        else (_sha(policy_bytes) if policy_bytes is not None else _sha(b""))
    )
    return admit_detached_assertion(
        envelope,
        content,
        policy_json=policy_bytes,
        policy_digest=selected,
        trust_class=trust_class,
        expected=expected,
        mode=mode,
        clock_time=clock_time,
        receipt_json=receipt,
        limits=_LIMITS,
    )


def _receipt(
    envelope: bytes,
    policy: dict[str, Any],
    rows: list[dict[str, Any]],
    *,
    principal: str = "planner-1",
    countersigner: str = "admission-desk",
    key: Any = COUNTER,
    key_id: str = COUNTER_ID,
    trusted_time: str = "2026-12-02T09:00:00Z",
    descending: bool = False,
) -> bytes:
    """Return a countersigned admission receipt binding the given rows, sorted unless asked otherwise."""
    body = {
        "schema_id": "evidence_manifest_toolkit.admission_receipt.v1",
        "assertion_digest": _sha(envelope),
        "key_id": PLANNER_ID,
        "principal": principal,
        "policy_digest": _sha(rfc8785.dumps(policy)),
        "eligible_row_digests": sorted((_row_digest(r) for r in rows), reverse=descending),
        "countersigner": countersigner,
        "countersigner_key_id": key_id,
        "trusted_time": trusted_time,
    }
    signature = eddsa.new(key, "rfc8032").sign(_RECEIPT_PREFIX + rfc8785.dumps(body))
    return rfc8785.dumps({"receipt": body, "signature": _b64(signature)})


CONTENT = _content()
ROW_A = _row("row-a")


def _valid() -> tuple[bytes, dict[str, Any]]:
    """Return a valid envelope and its policy."""
    return _envelope(_statement(CONTENT)), _policy([ROW_A])


def test_one_complete_row_admits_and_names_that_row() -> None:
    """One complete row admits and names that row."""
    envelope, policy = _valid()
    decision = _admit(envelope, CONTENT, policy)
    assert decision.outcome == "admitted"
    assert decision.code is None
    assert decision.eligible_row_digests == (_row_digest(ROW_A),)
    assert decision.key_id == PLANNER_ID
    assert decision.policy_digest == _sha(rfc8785.dumps(policy))
    assert decision.time_source == "clock"
    assert decision.trusted_time == "2026-12-03T12:00:00Z"


@pytest.mark.parametrize("reverse", [False, True])
def test_two_complete_renewals_admit_and_are_both_named_in_digest_order(reverse: bool) -> None:
    """Two complete renewals admit and are both named in digest order."""
    renewal = _row("row-b", valid_from="2026-12-02T00:00:00Z", valid_until="2027-01-31T00:00:00Z")
    rows = [renewal, ROW_A] if reverse else [ROW_A, renewal]
    decision = _admit(_envelope(_statement(CONTENT)), CONTENT, _policy(rows))
    assert decision.outcome == "admitted"
    assert decision.eligible_row_digests == tuple(
        sorted([_row_digest(ROW_A), _row_digest(renewal)])
    )


def test_a_revoked_row_beside_a_complete_renewal_names_only_the_renewal() -> None:
    """A revoked row beside a complete renewal names only the renewal."""
    renewal = _row("row-b")
    policy = _policy([ROW_A, renewal], revoked_rows=["row-a"])
    decision = _admit(_envelope(_statement(CONTENT)), CONTENT, policy)
    assert decision.outcome == "admitted"
    assert decision.eligible_row_digests == (_row_digest(renewal),)


def _refused(decision: AdmissionDecision, code: str) -> None:
    """Assert a refusal with the given code and no eligible rows."""
    assert decision.outcome == "refused"
    assert decision.code == code
    assert decision.eligible_row_digests == ()


def test_no_policy_refuses_policy_missing() -> None:
    """No policy refuses policy missing."""
    envelope, _ = _valid()
    _refused(_admit(envelope, CONTENT, None), "policy_missing")


def test_a_policy_other_than_the_selected_digest_refuses_policy_invalid() -> None:
    """A policy other than the selected digest refuses policy invalid."""
    envelope, policy = _valid()
    _refused(_admit(envelope, CONTENT, policy, digest=_sha(b"another snapshot")), "policy_invalid")


def test_duplicate_row_identities_refuse_policy_invalid() -> None:
    """Duplicate row identities refuse policy invalid."""
    envelope, _ = _valid()
    _refused(
        _admit(envelope, CONTENT, _policy([ROW_A, _row("row-a", role="other")])), "policy_invalid"
    )


@pytest.mark.parametrize("trust_class", ["delegated", "unsigned"])
def test_a_class_outside_version_three_refuses_unsupported_trust_class(trust_class: str) -> None:
    """A class outside version three refuses unsupported trust class."""
    envelope, policy = _valid()
    _refused(_admit(envelope, CONTENT, policy, trust_class=trust_class), "unsupported_trust_class")


def test_a_policy_of_another_class_refuses_wrong_trust_class() -> None:
    """A policy of another class refuses wrong trust class."""
    envelope, _ = _valid()
    _refused(
        _admit(envelope, CONTENT, _policy([ROW_A], trust_class="delegated")), "wrong_trust_class"
    )


def test_signed_kind_different_from_the_content_kind_refuses_kind_unresolved() -> None:
    """Signed kind different from the content kind refuses kind unresolved."""
    content = _content(kind="authority")
    envelope = _envelope(_statement(content))
    _refused(_admit(envelope, content, _policy([ROW_A])), "kind_unresolved")


def test_a_schema_without_a_profile_refuses_kind_unresolved() -> None:
    """A schema without a profile refuses kind unresolved."""
    envelope = _envelope(_statement(CONTENT, content_schema_id="example.unknown.v1"))
    _refused(_admit(envelope, CONTENT, _policy([ROW_A])), "kind_unresolved")


def test_content_that_is_not_the_signed_content_refuses_kind_unresolved() -> None:
    """Content that is not the signed content refuses kind unresolved."""
    envelope, policy = _valid()
    _refused(_admit(envelope, _content(issuer="planner-2"), policy), "kind_unresolved")


def test_an_unknown_scope_axis_refuses_scope_axis_unknown() -> None:
    """An unknown scope axis refuses scope axis unknown."""
    scope = {"calibration_snapshot": "snap-3", "device_revision": "rev-A", "site": "lab-2"}
    envelope = _envelope(_statement(CONTENT, assertion_scope=scope))
    _refused(_admit(envelope, CONTENT, _policy([ROW_A])), "scope_axis_unknown")


def test_a_missing_required_axis_refuses_scope_axis_missing() -> None:
    """A missing required axis refuses scope axis missing."""
    envelope = _envelope(_statement(CONTENT, assertion_scope={"device_revision": "rev-A"}))
    _refused(_admit(envelope, CONTENT, _policy([ROW_A])), "scope_axis_missing")


def test_a_statement_changed_after_signing_refuses_invalid_signature() -> None:
    """A statement changed after signing refuses invalid signature."""
    statement = _statement(CONTENT)
    envelope = json.loads(_envelope(statement))
    envelope["statement"]["claimed_signed_at"] = "2026-12-04T12:00:00Z"
    _refused(_admit(rfc8785.dumps(envelope), CONTENT, _policy([ROW_A])), "invalid_signature")


def test_a_version_one_message_offered_as_version_three_refuses_invalid_signature() -> None:
    """A version one message offered as version three refuses invalid signature."""
    envelope = _envelope(_statement(CONTENT), prefix=b"GOTM-EMT-SIGNED-STATEMENT-V1\n")
    _refused(_admit(envelope, CONTENT, _policy([ROW_A])), "invalid_signature")


def test_a_stated_scope_digest_that_does_not_match_refuses_invalid_signature() -> None:
    """A stated scope digest that does not match refuses invalid signature."""
    envelope = _envelope(_statement(CONTENT, scope_digest=_sha(b"other scope")))
    _refused(_admit(envelope, CONTENT, _policy([ROW_A])), "invalid_signature")


def test_a_key_no_row_names_refuses_unknown_key() -> None:
    """A key no row names refuses unknown key."""
    envelope = _envelope(_statement(CONTENT, signer_key_id=OTHER_ID), key=OTHER)
    _refused(_admit(envelope, CONTENT, _policy([ROW_A])), "unknown_key")


def test_a_revoked_signer_key_refuses_revoked_key() -> None:
    """A revoked signer key refuses revoked key."""
    envelope, _ = _valid()
    _refused(_admit(envelope, CONTENT, _policy([ROW_A], revoked_keys=[PLANNER_ID])), "revoked_key")


def test_every_matching_row_revoked_with_the_key_intact_refuses_revoked_row() -> None:
    """Every matching row revoked with the key intact refuses revoked row."""
    envelope, _ = _valid()
    _refused(_admit(envelope, CONTENT, _policy([ROW_A], revoked_rows=["row-a"])), "revoked_row")


def test_one_valid_key_for_another_principal_refuses_principal_mismatch() -> None:
    """One valid key for another principal refuses principal mismatch."""
    content = _content(issuer="planner-2")
    envelope = _envelope(_statement(content))
    _refused(_admit(envelope, content, _policy([ROW_A])), "principal_mismatch")


def test_another_kind_under_the_same_schema_refuses_role_kind_mismatch() -> None:
    """Another kind under the same schema refuses role kind mismatch."""
    content = _content(kind="stale")
    envelope = _envelope(_statement(content, assertion_kind="stale"))
    expected = AdmissionExpectation(
        role="planner", schema_id=_SCHEMA, kind="stale", scope=EXPECTED.scope
    )
    _refused(_admit(envelope, content, _policy([ROW_A]), expected=expected), "role_kind_mismatch")


def test_a_row_of_another_role_refuses_role_kind_mismatch() -> None:
    """A row of another role refuses role kind mismatch."""
    envelope, _ = _valid()
    _refused(
        _admit(envelope, CONTENT, _policy([_row("row-a", role="bench")])), "role_kind_mismatch"
    )


def test_a_purpose_no_row_permits_refuses_purpose_mismatch() -> None:
    """A purpose no row permits refuses purpose mismatch."""
    envelope = _envelope(_statement(CONTENT, purpose="deployment"))
    _refused(_admit(envelope, CONTENT, _policy([ROW_A])), "purpose_mismatch")


def test_a_scope_value_the_row_does_not_grant_refuses_scope_mismatch() -> None:
    """A scope value the row does not grant refuses scope mismatch."""
    row = _row("row-a", scope={"calibration_snapshot": "snap-3", "device_revision": "rev-B"})
    envelope, _ = _valid()
    _refused(_admit(envelope, CONTENT, _policy([row])), "scope_mismatch")


def test_a_scope_other_than_the_expected_one_refuses_scope_mismatch() -> None:
    """A scope other than the expected one refuses scope mismatch."""
    envelope, policy = _valid()
    expected = AdmissionExpectation(
        role="planner",
        schema_id=_SCHEMA,
        kind="proposal",
        scope={"calibration_snapshot": "snap-4", "device_revision": "rev-A"},
    )
    _refused(_admit(envelope, CONTENT, policy, expected=expected), "scope_mismatch")


def test_two_partial_rows_never_combine_into_a_cover() -> None:
    """Two partial rows never combine into a cover."""
    left = _row("row-l", scope={"calibration_snapshot": "snap-3", "device_revision": "rev-B"})
    right = _row("row-r", scope={"calibration_snapshot": "snap-9", "device_revision": "rev-A"})
    envelope, _ = _valid()
    _refused(_admit(envelope, CONTENT, _policy([left, right])), "scope_mismatch")


def test_no_clock_in_current_mode_refuses_trusted_time_unavailable() -> None:
    """No clock in current mode refuses trusted time unavailable."""
    envelope, policy = _valid()
    _refused(_admit(envelope, CONTENT, policy, clock_time=None), "trusted_time_unavailable")


@pytest.mark.parametrize(
    ("clock", "outcome"),
    [
        ("2026-12-01T00:00:00Z", "admitted"),
        ("2026-11-30T23:59:59.999999999Z", "refused"),
        ("2026-12-30T23:59:59.999999999Z", "admitted"),
        ("2026-12-31T00:00:00Z", "refused"),
    ],
)
def test_validity_is_half_open_to_the_nanosecond(clock: str, outcome: str) -> None:
    """Validity is half open to the nanosecond."""
    statement = _statement(CONTENT, claimed_signed_at="2026-12-15T00:00:00Z")
    decision = _admit(_envelope(statement), CONTENT, _policy([ROW_A]), clock_time=clock)
    assert decision.outcome == outcome
    assert decision.code == (None if outcome == "admitted" else "outside_validity")


def test_a_claimed_time_outside_the_window_refuses_even_with_trusted_time_inside() -> None:
    """A claimed time outside the window refuses even with trusted time inside."""
    envelope = _envelope(_statement(CONTENT, claimed_signed_at="2027-02-01T00:00:00Z"))
    _refused(_admit(envelope, CONTENT, _policy([ROW_A])), "outside_validity")


def test_a_historical_admission_under_a_named_countersigner_admits_at_the_receipt_time() -> None:
    """A historical admission under a named countersigner admits at the receipt time."""
    envelope, policy = _valid()
    receipt = _receipt(envelope, policy, [ROW_A])
    decision = _admit(envelope, CONTENT, policy, mode="historical", receipt=receipt)
    assert decision.outcome == "admitted"
    assert decision.time_source == "receipt"
    assert decision.trusted_time == "2026-12-02T09:00:00Z"
    assert decision.eligible_row_digests == (_row_digest(ROW_A),)


def test_historical_mode_without_a_receipt_refuses_trusted_time_unavailable() -> None:
    """Historical mode without a receipt refuses trusted time unavailable."""
    envelope, policy = _valid()
    _refused(_admit(envelope, CONTENT, policy, mode="historical"), "trusted_time_unavailable")


def test_a_receipt_replayed_against_another_snapshot_refuses() -> None:
    """A receipt replayed against another snapshot refuses."""
    envelope, policy = _valid()
    receipt = _receipt(envelope, policy, [ROW_A])
    other = _policy([ROW_A, _row("row-b")])
    _refused(
        _admit(envelope, CONTENT, other, mode="historical", receipt=receipt),
        "trusted_time_unavailable",
    )


def test_a_receipt_for_another_assertion_refuses() -> None:
    """A receipt for another assertion refuses."""
    envelope, policy = _valid()
    other_envelope = _envelope(_statement(CONTENT, claim_ids=["claim-2"]))
    receipt = _receipt(other_envelope, policy, [ROW_A])
    _refused(
        _admit(envelope, CONTENT, policy, mode="historical", receipt=receipt),
        "trusted_time_unavailable",
    )


def test_a_receipt_from_an_unnamed_countersigner_refuses() -> None:
    """A receipt from an unnamed countersigner refuses."""
    envelope, policy = _valid()
    receipt = _receipt(
        envelope, policy, [ROW_A], countersigner="desk-9", key=OTHER, key_id=OTHER_ID
    )
    decision = _admit(envelope, CONTENT, policy, mode="historical", receipt=receipt)
    _refused(decision, "trusted_time_unavailable")
    assert decision.pointer == "/receipt/countersigner"


def test_a_receipt_from_a_revoked_countersigner_key_refuses() -> None:
    """A receipt from a revoked countersigner key refuses."""
    envelope, _ = _valid()
    policy = _policy([ROW_A], revoked_keys=[COUNTER_ID])
    receipt = _receipt(envelope, policy, [ROW_A])
    decision = _admit(envelope, CONTENT, policy, mode="historical", receipt=receipt)
    _refused(decision, "trusted_time_unavailable")
    assert decision.pointer == "/receipt/countersigner_key_id"


def test_a_receipt_signed_by_a_key_other_than_the_named_countersigner_refuses() -> None:
    """A receipt signed by a key other than the named countersigner refuses."""
    envelope, policy = _valid()
    receipt = _receipt(envelope, policy, [ROW_A], key=OTHER)
    decision = _admit(envelope, CONTENT, policy, mode="historical", receipt=receipt)
    _refused(decision, "trusted_time_unavailable")
    assert decision.pointer == "/signature"


def test_an_assertion_of_another_kind_than_expected_refuses_even_when_a_row_grants_it() -> None:
    """An assertion of another kind than expected refuses even when a row grants it."""
    content = _content(kind="authority")
    envelope = _envelope(_statement(content, assertion_kind="authority"))
    row = _row("row-a", kinds=[[_SCHEMA, "authority"]])
    _refused(_admit(envelope, content, _policy([row])), "role_kind_mismatch")


def test_a_receipt_whose_set_is_not_the_eligible_set_refuses() -> None:
    """A receipt whose set is not the eligible set refuses."""
    envelope, policy = _valid()
    receipt = _receipt(envelope, policy, [ROW_A, _row("row-z")])
    _refused(
        _admit(envelope, CONTENT, policy, mode="historical", receipt=receipt),
        "trusted_time_unavailable",
    )


def test_a_receipt_that_certifies_its_own_countersigner_refuses_receipt_recursion() -> None:
    """A receipt that certifies its own countersigner refuses receipt recursion."""
    envelope, policy = _valid()
    desk = copy.deepcopy(policy)
    desk["countersigners"].append(
        {
            "principal": "planner-1",
            "key_id": PLANNER_ID,
            "valid_from": "2026-12-01T00:00:00Z",
            "valid_until": "2026-12-31T00:00:00Z",
        }
    )
    receipt = _receipt(
        envelope, desk, [ROW_A], countersigner="planner-1", key=PLANNER, key_id=PLANNER_ID
    )
    _refused(
        _admit(envelope, CONTENT, desk, mode="historical", receipt=receipt), "receipt_recursion"
    )


def test_a_receipt_later_than_the_qualified_clock_refuses_trusted_time_conflict() -> None:
    """A receipt later than the qualified clock refuses trusted time conflict."""
    envelope, policy = _valid()
    receipt = _receipt(envelope, policy, [ROW_A], trusted_time="2026-12-05T00:00:00Z")
    decision = _admit(envelope, CONTENT, policy, mode="historical", receipt=receipt)
    _refused(decision, "trusted_time_conflict")


def test_the_countersigner_is_judged_by_the_clock_not_by_another_receipt() -> None:
    """The countersigner is judged by the clock not by another receipt."""
    envelope, policy = _valid()
    receipt = _receipt(envelope, policy, [ROW_A])
    late = _admit(
        envelope,
        CONTENT,
        policy,
        mode="historical",
        receipt=receipt,
        clock_time="2027-01-05T00:00:00Z",
    )
    _refused(late, "trusted_time_unavailable")


def _policy_defect(change: str) -> dict[str, Any]:
    """Return the valid policy with one named defect."""
    policy = _policy([ROW_A])
    row = policy["grants"][0]
    defects: dict[str, Any] = {
        "schema": lambda: policy.update(schema_id="other.policy.v1"),
        "class": lambda: policy.update(trust_class="quantum"),
        "key encoding": lambda: policy["keys"].update({PLANNER_ID: "@@@"}),
        "key identity": lambda: policy["keys"].update({PLANNER_ID: OTHER_PUB}),
        "profiles": lambda: policy.update(profiles={}),
        "required axis": lambda: policy["profiles"][0].update(required_axes=["site"]),
        "grants": lambda: policy.update(grants={}),
        "row key": lambda: row.update(key_id="ed25519:" + "0" * 64),
        "row kinds": lambda: row.update(kinds=[["only-one"]]),
        "row purposes": lambda: row.update(purposes="evidence"),
        "repeated purposes": lambda: row.update(purposes=["evidence", "evidence"]),
        "empty principal": lambda: row.update(principal=""),
        "row scope": lambda: row.update(scope=["rev-A"]),
        "impossible date": lambda: row.update(valid_from="2026-02-30T00:00:00Z"),
        "empty window": lambda: row.update(valid_until=row["valid_from"]),
        "countersigners": lambda: policy.update(countersigners={}),
        "countersigner key": lambda: policy["countersigners"][0].update(
            key_id="ed25519:" + "0" * 64
        ),
        "extra policy member": lambda: policy.update(extra_policy_field="x"),
        "extra profile member": lambda: policy["profiles"][0].update(extra_profile_field="x"),
        "extra row member": lambda: row.update(unknown_restriction="staging-only"),
        "missing row member": lambda: row.pop("role"),
        "extra countersigner member": lambda: policy["countersigners"][0].update(extra_cs="x"),
        "relative kind pointer": lambda: policy["profiles"][0].update(kind_pointer="kind"),
        "relative principal pointer": lambda: policy["profiles"][0].update(
            principal_pointer="issuer_id"
        ),
        "relative pointer on an unused profile": lambda: policy["profiles"].append(
            dict(policy["profiles"][0], schema_id="example.unused.v1", kind_pointer="relative")
        ),
    }
    defects[change]()
    return policy


@pytest.mark.parametrize(
    "change",
    [
        "schema",
        "class",
        "key encoding",
        "key identity",
        "profiles",
        "required axis",
        "grants",
        "row key",
        "row kinds",
        "row purposes",
        "repeated purposes",
        "empty principal",
        "row scope",
        "impossible date",
        "empty window",
        "countersigners",
        "countersigner key",
        "extra policy member",
        "extra profile member",
        "extra row member",
        "missing row member",
        "extra countersigner member",
        "relative kind pointer",
        "relative principal pointer",
        "relative pointer on an unused profile",
    ],
)
def test_each_policy_defect_refuses_policy_invalid(change: str) -> None:
    """Each policy defect refuses policy_invalid."""
    envelope, _ = _valid()
    _refused(_admit(envelope, CONTENT, _policy_defect(change)), "policy_invalid")


def test_policy_bytes_that_are_not_json_refuse_policy_invalid() -> None:
    """Policy bytes that are not JSON refuse policy_invalid, even when they are the selected bytes."""
    envelope, _ = _valid()
    raw = b'{"schema_id":'
    decision = admit_detached_assertion(
        envelope,
        CONTENT,
        policy_json=raw,
        policy_digest=_sha(raw),
        trust_class="software",
        expected=EXPECTED,
        mode="current",
        clock_time="2026-12-03T12:00:00Z",
        receipt_json=None,
        limits=_LIMITS,
    )
    _refused(decision, "policy_invalid")


def _envelope_defect(change: str) -> bytes:
    """Return the valid envelope bytes with one named defect."""
    statement = _statement(CONTENT)
    signed = json.loads(_envelope(statement))
    if change == "not json":
        return b'{"statement":'
    if change == "extra member":
        signed["note"] = "x"
    elif change == "extra field":
        signed["statement"]["note"] = "x"
    elif change == "signature encoding":
        signed["signature"] = "@@@"
    elif change == "short signature":
        signed["signature"] = _b64(b"\x01" * 63)
    elif change == "profile":
        return _envelope(_statement(CONTENT, profile_id="other.profile.v1"))
    elif change == "purpose":
        return _envelope(_statement(CONTENT, purpose="marketing"))
    elif change == "root purpose":
        return _envelope(_statement(CONTENT, purpose="trust_snapshot"))
    return rfc8785.dumps(signed)


@pytest.mark.parametrize(
    "change",
    [
        "not json",
        "extra member",
        "extra field",
        "signature encoding",
        "short signature",
        "profile",
        "purpose",
        "root purpose",
    ],
)
def test_each_envelope_defect_refuses_invalid_signature(change: str) -> None:
    """Each envelope or statement defect refuses invalid_signature."""
    _refused(_admit(_envelope_defect(change), CONTENT, _policy([ROW_A])), "invalid_signature")


def test_a_scope_that_is_not_an_object_refuses_invalid_signature() -> None:
    """A scope that is not an object refuses invalid_signature."""
    envelope = _envelope(_statement(CONTENT, assertion_scope="rev-A"))
    _refused(_admit(envelope, CONTENT, _policy([ROW_A])), "invalid_signature")


@pytest.mark.parametrize("pointer", ["/issuers"])
def test_an_extractor_that_yields_no_kind_string_refuses_kind_unresolved(pointer: str) -> None:
    """An absolute extractor pointer that reaches a value other than a string refuses at stage 2.

    A pointer that is not absolute is a policy defect and refuses at stage 0 instead.
    """
    content = rfc8785.dumps(
        {"kind": "proposal", "issuers": ["planner-1"], "issuer_id": "planner-1"}
    )
    policy = _policy([ROW_A])
    policy["profiles"][0]["kind_pointer"] = pointer
    _refused(_admit(_envelope(_statement(content)), content, policy), "kind_unresolved")


def test_an_empty_extractor_pointer_makes_the_policy_invalid() -> None:
    """An empty extractor pointer is refused with the policy, before any content is read."""
    policy = _policy([ROW_A])
    policy["profiles"][0]["kind_pointer"] = ""
    envelope, _ = _valid()
    _refused(_admit(envelope, CONTENT, policy), "policy_invalid")


def test_content_that_is_not_json_refuses_kind_unresolved() -> None:
    """Signed content that is not JSON refuses kind_unresolved."""
    content = b'{"kind":'
    _refused(_admit(_envelope(_statement(content)), content, _policy([ROW_A])), "kind_unresolved")


def test_a_principal_read_through_a_list_index_admits() -> None:
    """An extractor may step through an array index to reach the principal."""
    content = rfc8785.dumps({"kind": "proposal", "issuers": ["planner-1"], "plan": "plan-7"})
    policy = _policy([ROW_A])
    policy["profiles"][0]["principal_pointer"] = "/issuers/0"
    decision = _admit(_envelope(_statement(content)), content, policy)
    assert decision.outcome == "admitted"


@pytest.mark.parametrize(
    "pointer",
    [
        "/issuers/1",
        "/issuers/01",
        "/issuer_id/x",
        "/issuers/\N{SUPERSCRIPT TWO}",
        pytest.param("/issuers/" + "9" * 5000, id="an index of 5000 digits"),
    ],
)
def test_an_extractor_path_that_does_not_resolve_refuses_kind_unresolved(pointer: str) -> None:
    """An index past the end, no canonical decimal index or a step into a string does not resolve."""
    content = rfc8785.dumps(
        {"kind": "proposal", "issuers": ["planner-1"], "issuer_id": "planner-1"}
    )
    policy = _policy([ROW_A])
    policy["profiles"][0]["principal_pointer"] = pointer
    _refused(_admit(_envelope(_statement(content)), content, policy), "kind_unresolved")


def test_a_receipt_of_another_record_kind_refuses() -> None:
    """A receipt body that is not an admission receipt refuses trusted_time_unavailable."""
    envelope, policy = _valid()
    signed = json.loads(_receipt(envelope, policy, [ROW_A]))
    signed["receipt"]["schema_id"] = "other.receipt.v1"
    resigned = eddsa.new(COUNTER, "rfc8032").sign(
        _RECEIPT_PREFIX + rfc8785.dumps(signed["receipt"])
    )
    signed["signature"] = _b64(resigned)
    decision = _admit(envelope, CONTENT, policy, mode="historical", receipt=rfc8785.dumps(signed))
    _refused(decision, "trusted_time_unavailable")


def test_an_unknown_evaluation_mode_refuses_trusted_time_unavailable() -> None:
    """An evaluation mode other than current or historical refuses trusted_time_unavailable."""
    envelope, policy = _valid()
    _refused(_admit(envelope, CONTENT, policy, mode="future"), "trusted_time_unavailable")


def test_a_receipt_about_an_admission_receipt_refuses_receipt_recursion() -> None:
    """An assertion whose content is itself an admission receipt cannot be admitted through a receipt."""
    receipt_schema = "evidence_manifest_toolkit.admission_receipt.v1"
    content = rfc8785.dumps({"kind": "receipt", "issuer_id": "planner-1", "plan": "plan-7"})
    envelope = _envelope(
        _statement(content, content_schema_id=receipt_schema, assertion_kind="receipt")
    )
    policy = _policy([_row("row-a", kinds=[[receipt_schema, "receipt"]])])
    policy["profiles"].append(dict(policy["profiles"][0], schema_id=receipt_schema))
    receipt = _receipt(envelope, policy, policy["grants"])
    expected = AdmissionExpectation(
        role="planner", schema_id=receipt_schema, kind="receipt", scope=EXPECTED.scope
    )
    decision = _admit(
        envelope, content, policy, expected=expected, mode="historical", receipt=receipt
    )
    _refused(decision, "receipt_recursion")


_SCHEMAS = Path(__file__).resolve().parents[2] / "src" / "evidence_manifest_toolkit" / "_schemas"


def _validator(name: str) -> Draft202012Validator:
    """Return a strict validator for one shipped version 3 schema, with the grant schema resolvable."""
    grant = json.loads((_SCHEMAS / "assertion_grant.json").read_text(encoding="utf-8"))
    registry: Registry[Any] = Registry().with_resource(grant["$id"], Resource.from_contents(grant))
    return Draft202012Validator(
        json.loads((_SCHEMAS / name).read_text(encoding="utf-8")), registry=registry
    )


def test_the_shipped_schemas_accept_the_valid_objects() -> None:
    """The shipped schemas accept the statement, policy, rows and receipt this module builds."""
    envelope, policy = _valid()
    assert not list(
        _validator("signed_statement_v2.json").iter_errors(json.loads(envelope)["statement"])
    )
    assert not list(_validator("assertion_policy.json").iter_errors(policy))
    for row in policy["grants"]:
        assert not list(_validator("assertion_grant.json").iter_errors(row))
    receipt = json.loads(_receipt(envelope, policy, [ROW_A]))["receipt"]
    assert not list(_validator("admission_receipt.json").iter_errors(receipt))


@pytest.mark.parametrize(
    ("name", "change"),
    [
        ("signed_statement_v2.json", {"purpose": "trust_snapshot"}),
        ("signed_statement_v2.json", {"signature_context": "root_control"}),
        ("signed_statement_v2.json", {"note": "x"}),
        ("assertion_grant.json", {"key_id": "not-a-key"}),
        ("assertion_grant.json", {"kinds": [["only-one"]]}),
        ("admission_receipt.json", {"eligible_row_digests": []}),
        ("assertion_policy.json", {"trust_class": "quantum"}),
    ],
)
def test_the_shipped_schemas_refuse_the_named_defects(name: str, change: dict[str, Any]) -> None:
    """Each shipped schema refuses the named defect."""
    envelope, policy = _valid()
    subjects = {
        "signed_statement_v2.json": json.loads(envelope)["statement"],
        "assertion_grant.json": copy.deepcopy(ROW_A),
        "admission_receipt.json": json.loads(_receipt(envelope, policy, [ROW_A]))["receipt"],
        "assertion_policy.json": policy,
    }
    subject = dict(subjects[name], **change)
    assert list(_validator(name).iter_errors(subject))


def test_a_relative_extractor_pointer_is_refused_by_the_policy_schema() -> None:
    """The policy schema refuses an extractor pointer that is not absolute."""
    policy = _policy([ROW_A])
    policy["profiles"][0]["kind_pointer"] = "kind"
    assert list(_validator("assertion_policy.json").iter_errors(policy))


@pytest.mark.parametrize("policy", [None, "selected"], ids=("no-snapshot", "snapshot"))
def test_invalid_bounds_are_refused_before_stage_zero(policy: str | None) -> None:
    """The bounds are checked first, so no stage runs and no snapshot is missing yet."""
    envelope, selected = _valid()
    snapshot = None if policy is None else rfc8785.dumps(selected)
    with pytest.raises(ConfigurationError) as caught:
        admit_detached_assertion(
            envelope,
            CONTENT,
            policy_json=snapshot,
            policy_digest=_sha(snapshot if snapshot is not None else b""),
            trust_class="software",
            expected=EXPECTED,
            mode="current",
            clock_time="2026-12-03T12:00:00Z",
            receipt_json=None,
            limits=Limits(0, 1, 1, 1, 1, 1),
        )
    assert caught.value.reason.pointer == "/limits/max_json_bytes"


_PROBE = """
import json, sys
from evidence_manifest_toolkit import AdmissionExpectation, ConfigurationError, Limits, admit_detached_assertion
case = json.loads(open(sys.argv[1], encoding="utf-8").read())
limits = Limits(2_000_000, 2_000_000, 16_777_216, 1024, 64, 64)
expected = AdmissionExpectation(**case["expected"])
common = dict(policy_digest=case["policy_digest"], trust_class=case["trust_class"], expected=expected,
              mode=case["mode"], clock_time=case["clock_time"], receipt_json=None, limits=limits)
missing = admit_detached_assertion(case["envelope"].encode(), case["content"].encode(), policy_json=None, **common)
try:
    admit_detached_assertion(case["envelope"].encode(), case["content"].encode(),
                             policy_json=case["policy"].encode(), **common)
    signed = "returned"
except ConfigurationError as error:
    signed = [error.reason.code, error.reason.detail]
print(json.dumps({"missing": [missing.outcome, missing.code], "signed": signed}))
"""


def test_without_the_signature_provider_admission_imports_and_refuses_by_configuration(
    tmp_path: Path,
) -> None:
    """Without pycryptodome the package imports, stage 0 still refuses, and verification is a configuration error.

    The interpreter is a real environment without the provider, as the other provider-boundary tests build it; no
    import is intercepted.
    """
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(
        PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(tmp_path), TMP=str(tmp_path), TEMP=str(tmp_path)
    )
    python = _without_provider(tmp_path / "absent-provider", environment)
    pack = json.loads(
        (
            Path(__file__).resolve().parents[2] / "conformance/evidence-core/v3/vectors.json"
        ).read_bytes()
    )
    (case,) = [case for case in pack["cases"] if case["id"] == "admit-one-row"]
    case_file = tmp_path / "case.json"
    case_file.write_text(json.dumps(case), encoding="utf-8")
    run = subprocess.run(
        [str(python), "-B", "-c", _PROBE, str(case_file)],
        cwd=Path(__file__).resolve().parents[2] / "src",
        env=environment,
        capture_output=True,
        text=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout) == {
        "missing": ["refused", "policy_missing"],
        "signed": [
            "configuration_error",
            "A conforming local verifier for the required signature profile is unavailable.",
        ],
    }


def test_an_empty_claim_list_refuses_invalid_signature() -> None:
    """A signed statement with no claims is outside the version 2 statement schema and refuses at stage 3."""
    decision = _admit(_envelope(_statement(CONTENT, claim_ids=[])), CONTENT, _policy([ROW_A]))
    _refused(decision, "invalid_signature")
    assert decision.pointer == "/statement/claim_ids"


@pytest.mark.parametrize(
    "field, value",
    [
        ("signer_key_id", "not-an-ed25519-id"),
        ("signer_key_id", "ed25519:" + "A" * 64),
        ("scope_digest", "sha256:not-hex"),
    ],
)
def test_a_malformed_statement_identifier_refuses_invalid_signature_before_unknown_key(
    field: str, value: str
) -> None:
    """A malformed key identifier or digest is a stage 3 refusal, never a stage 4 unknown key."""
    decision = _admit(_envelope(_statement(CONTENT, **{field: value})), CONTENT, _policy([ROW_A]))
    _refused(decision, "invalid_signature")
    assert decision.pointer == f"/statement/{field}"


def test_a_receipt_whose_rows_are_not_sorted_refuses() -> None:
    """A receipt binds the sorted set of eligible row digests; the same rows in another order refuse."""
    row_b = _row("row-b", valid_until="2026-12-30T00:00:00Z")
    envelope, policy = _envelope(_statement(CONTENT)), _policy([ROW_A, row_b])
    assert _row_digest(ROW_A) != _row_digest(row_b)
    sorted_receipt = _receipt(envelope, policy, [ROW_A, row_b])
    assert (
        _admit(envelope, CONTENT, policy, mode="historical", receipt=sorted_receipt).outcome
        == "admitted"
    )
    unsorted = _receipt(envelope, policy, [ROW_A, row_b], descending=True)
    _refused(
        _admit(envelope, CONTENT, policy, mode="historical", receipt=unsorted),
        "trusted_time_unavailable",
    )


def test_a_signature_failure_names_the_version_two_message() -> None:
    """The stage 3 detail names the version 2 message that the signature covers."""
    statement = _statement(CONTENT)
    signed = json.loads(_envelope(statement))
    signed["statement"]["claim_ids"] = ["claim-2"]
    signed["statement"]["scope_digest"] = _statement(CONTENT, claim_ids=["claim-2"])["scope_digest"]
    decision = _admit(rfc8785.dumps(signed), CONTENT, _policy([ROW_A]))
    _refused(decision, "invalid_signature")
    assert decision.detail == "Signature does not verify over the version 2 message."
