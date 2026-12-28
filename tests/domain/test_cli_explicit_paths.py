# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — explicit command argument path transport

"""Verify malformed path refusals through complete offline commands."""

from pathlib import Path

import pytest
from tests.domain.test_cli_evidence_sources import _hashes, _inputs, _source, _transport

from evidence_manifest_toolkit._cli import main


@pytest.mark.parametrize(
    ("command", "option", "detail"),
    [
        ("verify", "--content", "Input could not be read."),
        ("verify", "--limits", "Input could not be read."),
        ("verify", "--objects", "The requested local storage operation failed."),
        ("verify", "--report", "Output could not be stored."),
        ("seal", "--output", "Output could not be stored."),
    ],
)
@pytest.mark.parametrize("position", ["parent", "leaf"])
def test_explicit_command_refuses_nul_in_a_local_path(
    command: str,
    option: str,
    detail: str,
    position: str,
    tmp_path: Path,
    capfdbinary: pytest.CaptureFixture[bytes],
) -> None:
    """Report a storage error, preserve caller inputs and publish no partial output.

    Parameters
    ----------
    command : str
        Original verification or seal command.
    option : str
        Explicit argument whose selected local path is malformed.
    detail : str
        Original public storage refusal text for that argument's role.
    position : str
        Path component containing the invalid character.
    tmp_path : Path
        Original caller inputs and the existing parent of a fresh destination.
    capfdbinary : CaptureFixture
        Captured whole binary response from the real console callable.
    """
    case = "verify-current-whole-fixture" if command == "verify" else "seal-unsigned-whole-fixture"
    source = _source(case)
    arguments = _inputs(source, tmp_path)
    destination = tmp_path / "new-output"
    output_option = "--report" if command == "verify" else "--output"
    arguments.extend([output_option, str(destination)])
    selected = arguments.index(option) + 1
    original = arguments[selected]
    # Select an absent basename so this test needs no special filesystem objects.
    path = Path(arguments[selected]).with_name("invalid-path")
    if position == "parent":
        path = path.parent.with_name("invalid-parent\0suffix") / path.name
    else:
        path = path.with_name("invalid-path\0suffix")
    arguments[selected] = str(path)
    before = _hashes(tmp_path)
    entries = set(tmp_path.iterdir())

    assert main(arguments) == 3

    captured = capfdbinary.readouterr()
    assert captured.err == b""
    assert captured.out == _transport(
        {
            "operation": command,
            "reasons": [
                {
                    "code": "storage_error",
                    "subject_digest": None,
                    "claim_id": None,
                    "pointer": None,
                    "detail": detail,
                }
            ],
        }
    )
    assert set(tmp_path.iterdir()) == entries
    assert _hashes(tmp_path) == before

    if command == "verify":
        arguments[selected] = original
        recovered = arguments
        assert main(recovered) == 0
        expected = _transport(source["expected_entire_VerificationReport"])
        assert destination.read_bytes() == expected
        assert capfdbinary.readouterr() == (expected, b"")
