# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — operations run against a damaged package copy

"""Call one operation of the imported package and print its typed refusal.

``test_damaged_installation.py`` runs this program with a package copy first on the import
path. It prints the package's directory and the refusal's type, code and pointer as JSON.
"""

import json
import sys
from collections.abc import Callable
from dataclasses import replace
from importlib.resources import files
from pathlib import Path
from typing import Any, cast

from tests.domain.test_successor_trust import _callers, _sources
from tests.domain.test_verification_report_sources import (
    _bytes,
    _FileResolver,
    _object,
    _registry,
    _text,
)

import evidence_manifest_toolkit
from evidence_manifest_toolkit import EmtError, Limits, SigningRequest, reference_bytes, seal
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._claims import claim_inventory
from evidence_manifest_toolkit._configuration_wire import decode_registry
from evidence_manifest_toolkit._entry_binding import bind_native_entry
from evidence_manifest_toolkit._entry_observation import capture_verifier_entry
from evidence_manifest_toolkit._signing_request import validate_signing_request

_FIXTURES = Path(__file__).parent / "fixtures/evidence-command-sources"
_DESCRIPTOR = "_native_entry_method.json"


def _seal_with(limits: Limits, **changes: str) -> None:
    """Seal the original manifest with changed fields in the first registry entry.

    Parameters
    ----------
    limits : Limits
        Original limits.
    **changes : str
        The entry's changed fields.
    """
    source = _object(json.loads((_FIXTURES / "verify-current-whole-fixture.json").read_bytes()))
    inputs = _object(source["complete_library_inputs"])
    registry = _registry(inputs["registry"])
    first = replace(registry.entries[0], **cast(Any, changes))
    seal(
        _bytes(inputs["content_json"]),
        schema_id=_text(inputs["schema_id"]),
        registry=replace(registry, entries=(first, *registry.entries[1:])),
        resolver=_FileResolver({}),
        limits=limits,
    )


def _bind(limits: Limits) -> None:
    """Bind this process's entry to the installed method descriptor, whatever it holds.

    Parameters
    ----------
    limits : Limits
        Original limits.
    """
    binding, references, _ = _sources()
    method = reference_bytes(
        files("evidence_manifest_toolkit").joinpath(_DESCRIPTOR).read_bytes(),
        media_type="application/json",
        digest_basis="raw_bytes",
        schema_id=None,
        limits=limits,
    )
    binding["entry_observation_method_ref"] = dict(method.to_mapping())
    bind_native_entry(
        capture_verifier_entry(),
        trust=_callers(binding, references, "current")[0],
        policy_reference=references[0],
        resolver=_FileResolver({}),
        budget=ReferenceBudget(limits),
    )


def main() -> None:
    """Run the operation that the first argument names and print its refusal."""
    limits = Limits(4194304, 4194304, 67108864, 2048, 32, 96)
    subject = "sha256:" + "a" * 64
    operations: dict[str, Callable[[], object]] = {
        "seal": lambda: _seal_with(limits),
        "seal-semantics": lambda: _seal_with(limits, common_semantics_id="fixture.unknown.v1"),
        "seal-profile": lambda: _seal_with(limits, closure_profile_id="fixture.unknown.v1"),
        "decode": lambda: decode_registry({"snapshot_ref": None, "entries": []}, limits=limits),
        "claims": lambda: claim_inventory({"claims": []}, subject=subject, limits=limits),
        "signing": lambda: validate_signing_request(SigningRequest({}), limits=limits),
        "bind": lambda: _bind(limits),
    }
    print(Path(str(evidence_manifest_toolkit.__file__)).parent)
    try:
        operations[sys.argv[1]]()
    except EmtError as error:
        print(json.dumps([type(error).__name__, error.reason.code, error.reason.pointer]))


if __name__ == "__main__":
    main()
