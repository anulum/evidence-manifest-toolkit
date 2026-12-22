# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — refusals of a package whose own resources were changed

"""Refuse to work from a packaged schema or method descriptor that was changed on disk.

Each case copies the package, changes one resource and runs one operation of the copy in its
own process. The operation refuses at the position that depends on the resource and never
continues with an incomplete source. The unchanged copy passes the same point.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from tests.domain.package_copy_inputs import PACKAGE, package_copy, run_copy

_OPERATIONS = Path(__file__).with_name("damaged_installation_operations.py")
_REGISTRY = "_schemas/registry_snapshot.json"
_DESCRIPTOR = "_native_entry_method.json"
_METHOD = "/trust/clock_entry_binding/entry_observation_method_ref"


def _outcome(directory: Path, changes: dict[str, bytes], operation: str) -> list[str | None]:
    """Run one operation of a changed package copy and return its refusal.

    Parameters
    ----------
    directory : Path
        Owned directory for the copy.
    changes : dict
        The changed resources.
    operation : str
        The operation's name.

    Returns
    -------
    list
        The error's type, code and pointer.
    """
    root = package_copy(directory, changes)
    result = run_copy(root, str(_OPERATIONS), operation)
    assert (result.returncode, result.stderr) == (0, b"")
    location, refusal = result.stdout.decode("utf-8").splitlines()
    assert Path(location) == root / "src/evidence_manifest_toolkit"
    outcome: list[str | None] = json.loads(refusal)
    return outcome


def _open_entries() -> bytes:
    """Return the registry snapshot schema with a grammar that admits every entry."""
    schema = json.loads((PACKAGE / _REGISTRY).read_bytes())
    schema["properties"]["entries"]["items"] = {}
    return json.dumps(schema).encode("utf-8")


@pytest.mark.parametrize(
    ("resource", "data", "operation", "pointer"),
    (
        (_REGISTRY, b"true", "seal", "/registry/entries"),
        (_REGISTRY, b"true", "decode", "/registry/entries"),
        ("_schemas/manifest.json", b"true", "claims", "/registry/entries"),
        ("_schemas/signed_statement.json", b"true", "signing", "/registry/entries"),
        (_REGISTRY, None, "seal-semantics", "/registry/entries/0/common_semantics_id"),
        (_REGISTRY, None, "seal-profile", "/registry/entries/0/closure_profile_id"),
    ),
    ids=(
        "seal-without-grammar",
        "decode-without-grammar",
        "claims-without-grammar",
        "signing-without-grammar",
        "open-grammar-semantics",
        "open-grammar-profile",
    ),
)
def test_a_changed_common_schema_never_widens_what_is_admitted(
    tmp_path: Path, resource: str, data: bytes | None, operation: str, pointer: str
) -> None:
    """A schema that admits everything is refused, or leaves the fixed identities checked.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the package copy.
    resource : str
        The changed schema.
    data : bytes or None
        Its new bytes; the open entry grammar when None.
    operation : str
        The operation that reads it.
    pointer : str
        Expected position of the configuration error.
    """
    changes = {resource: _open_entries() if data is None else data}
    assert _outcome(tmp_path, changes, operation) == [
        "ConfigurationError",
        "configuration_error",
        pointer,
    ]


def _without_a_field(value: dict[str, Any]) -> None:
    """Remove the clock's name."""
    del value["clock_name"]


def _another_clock(value: dict[str, Any]) -> None:
    """Name another clock."""
    value["clock_name"] = "CLOCK_REALTIME"


def _one_file_fewer(value: dict[str, Any]) -> None:
    """Drop the last implementation file."""
    value["implementation_files"].pop()


def _row_without_digest(value: dict[str, Any]) -> None:
    """Drop the first implementation file's digest."""
    del value["implementation_files"][0]["sha256"]


def _another_digest(value: dict[str, Any]) -> None:
    """Give the first implementation file another digest."""
    value["implementation_files"][0]["sha256"] = "0" * 64


@pytest.mark.parametrize(
    "change",
    (
        None,
        _without_a_field,
        _another_clock,
        _one_file_fewer,
        _row_without_digest,
        _another_digest,
    ),
    ids=("broken-json", "field-missing", "clock", "population", "row-shape", "row-digest"),
)
def test_a_changed_entry_method_descriptor_is_refused(
    tmp_path: Path, change: Callable[[dict[str, Any]], None] | None
) -> None:
    """A caller that pins the changed descriptor is refused at its method reference.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the package copy.
    change : callable or None
        The change; broken JSON when None.
    """
    data = (PACKAGE / _DESCRIPTOR).read_bytes()
    if change is None:
        data = data[:-3]
    else:
        value = json.loads(data)
        change(value)
        data = json.dumps(value).encode("utf-8")
    assert _outcome(tmp_path, {_DESCRIPTOR: data}, "bind") == [
        "ConfigurationError",
        "configuration_error",
        _METHOD,
    ]


def test_an_unchanged_copy_passes_the_same_descriptor(tmp_path: Path) -> None:
    """The unchanged descriptor is accepted; the next source, which nothing supplies, is missing.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the package copy.
    """
    kind, _, _ = _outcome(tmp_path, {}, "bind")
    assert kind == "InputRefused" or kind == "ReferenceUnavailable"
