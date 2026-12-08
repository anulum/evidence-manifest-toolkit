# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — evidence core conformance pack, version 3

"""Run every case of the version 3 conformance pack against admit_detached_assertion.

The pack is built outside the repository from independent helpers and real Ed25519 keys; each case states its
expected outcome, refusal code and eligible row digests as literals. This module pins the pack's bytes and requires
the operation to reproduce every stated decision.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from evidence_manifest_toolkit import AdmissionExpectation, Limits, admit_detached_assertion
from tests.conftest import SOURCE

PACK = SOURCE / "conformance" / "evidence-core" / "v3" / "vectors.json"
PACK_SHA256 = "5d2d851443bb3aa2277b5d86b0f71ba3d6ce83a5a6bec66d4739d117bf81ab66"
LIMITS = Limits(
    max_json_bytes=2_000_000,
    max_blob_bytes=2_000_000,
    max_total_reference_bytes=16_777_216,
    max_reference_count=1024,
    max_graph_depth=64,
    max_json_depth=64,
)
CODES = (
    "policy_missing",
    "policy_invalid",
    "unsupported_trust_class",
    "wrong_trust_class",
    "kind_unresolved",
    "scope_axis_unknown",
    "scope_axis_missing",
    "invalid_signature",
    "unknown_key",
    "revoked_key",
    "revoked_row",
    "principal_mismatch",
    "role_kind_mismatch",
    "purpose_mismatch",
    "scope_mismatch",
    "trusted_time_unavailable",
    "trusted_time_conflict",
    "receipt_recursion",
    "outside_validity",
)


def load_cases() -> list[dict[str, Any]]:
    """Return the pack's cases from its pinned bytes."""
    return list(json.loads(Path(PACK).read_bytes())["cases"])


def test_the_pack_is_the_pinned_version_three() -> None:
    """The pack has the recorded bytes and names its contract and operation."""
    raw = Path(PACK).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PACK_SHA256
    pack = json.loads(raw)
    assert set(pack) == {"pack", "version", "contract", "operation", "cases"}
    assert pack["pack"] == "evidence-core-conformance"
    assert pack["version"] == 3
    assert pack["contract"] == "docs/contracts/evidence-core-v3.md"
    assert pack["operation"] == "admit_detached_assertion"


def test_the_pack_exercises_every_refusal_code_and_admission() -> None:
    """Every refusal code of version 3 appears in the pack, and so do admissions."""
    seen = {case["code"] for case in load_cases()}
    assert set(CODES) <= seen
    assert None in seen


@pytest.mark.parametrize("case", load_cases(), ids=lambda case: str(case["id"]))
def test_each_case_reproduces_its_stated_decision(case: dict[str, Any]) -> None:
    """The operation reproduces the case's outcome, code and eligible row digests."""
    expected = AdmissionExpectation(**case["expected"])
    decision = admit_detached_assertion(
        case["envelope"].encode("utf-8"),
        case["content"].encode("utf-8"),
        policy_json=None if case["policy"] is None else case["policy"].encode("utf-8"),
        policy_digest=case["policy_digest"],
        trust_class=case["trust_class"],
        expected=expected,
        mode=case["mode"],
        clock_time=case["clock_time"],
        receipt_json=None if case["receipt"] is None else case["receipt"].encode("utf-8"),
        limits=LIMITS,
    )
    assert decision.outcome == case["outcome"]
    assert decision.code == case["code"]
    assert list(decision.eligible_row_digests) == case["eligible_row_digests"]
