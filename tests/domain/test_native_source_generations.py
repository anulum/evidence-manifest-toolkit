# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — complete native source generation correspondence

"""Keep an entire prior descriptor distinct from the actual current installation."""

import base64
import hashlib
import json
from dataclasses import dataclass, replace
from importlib.resources import files
from pathlib import Path
from typing import Final

import pytest
from tests.domain.test_clock_subject_sources import assert_whole_clock_source_workflow
from tests.domain.test_verification_report_sources import _array, _object, _text

from evidence_manifest_toolkit import BlobRef

_PREVIOUS = (
    Path(__file__).parent / "fixtures/native-implementation-before-registry-description.json"
)


@dataclass(frozen=True, slots=True)
class _FrozenPin:
    """Exact length and SHA-256 of a file that never changes, held as one pair.

    Attributes
    ----------
    byte_length : int
        Exact length of the file in bytes.
    sha256_base64 : str
        Standard base64 of the file's SHA-256 digest.

    Notes
    -----
    The digest is held in base64, not hexadecimal, on purpose. A re-pin tool that
    replaces a changed file's 64-character hexadecimal digest wherever the repository
    holds it once rewrote the previous generation's descriptor and its hexadecimal pin
    here together, so the pin moved with the file and caught nothing; such a tool cannot
    find this form. The pin does not protect against a deliberate edit of both the file
    and this pair: review refuses that, because the previous generation's descriptor
    never changes. Length and digest are one constant and are checked together, so
    neither can be updated without the other.
    """

    byte_length: int
    sha256_base64: str


_PREVIOUS_PIN: Final = _FrozenPin(25286, "GYDS7x7Xw2HnDOIDxFANIje1SHQIapSD8PTIPEg6p1M=")


def _frozen_pin_mismatches(data: bytes, pin: _FrozenPin) -> list[str]:
    """Name each field of a frozen pin that the given bytes do not match.

    Parameters
    ----------
    data : bytes
        Exact bytes of the pinned file.
    pin : _FrozenPin
        The file's length and base64 digest pair.

    Returns
    -------
    list[str]
        ``"byte_length"`` and then ``"sha256_base64"``, each only when that field
        differs; empty when the bytes match the whole pair.
    """
    digest = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
    checks = (
        ("byte_length", len(data) == pin.byte_length),
        ("sha256_base64", digest == pin.sha256_base64),
    )
    return [name for name, matches in checks if not matches]


def test_the_frozen_pin_checks_length_and_digest_from_one_pair() -> None:
    """Check the previous descriptor's length and base64 digest together, from one pair.

    Notes
    -----
    Each field of the pair is consulted on its own: a pair with only its length or only
    its digest changed is refused for that field; bytes that differ in one bit at the
    same length are refused for the digest, and one appended byte for both. The frozen
    file's hexadecimal digest appears nowhere in this module, so a re-pin tool that
    replaces hexadecimal digests has nothing here to rewrite.
    """
    previous = _PREVIOUS.read_bytes()
    assert _frozen_pin_mismatches(previous, _PREVIOUS_PIN) == []
    longer = replace(_PREVIOUS_PIN, byte_length=_PREVIOUS_PIN.byte_length + 1)
    assert _frozen_pin_mismatches(previous, longer) == ["byte_length"]
    empty = base64.b64encode(hashlib.sha256(b"").digest()).decode("ascii")
    other = replace(_PREVIOUS_PIN, sha256_base64=empty)
    assert _frozen_pin_mismatches(previous, other) == ["sha256_base64"]
    flipped = previous[:-1] + bytes([previous[-1] ^ 1])
    assert _frozen_pin_mismatches(flipped, _PREVIOUS_PIN) == ["sha256_base64"]
    appended = previous + b"\n"
    assert _frozen_pin_mismatches(appended, _PREVIOUS_PIN) == ["byte_length", "sha256_base64"]
    assert hashlib.sha256(previous).hexdigest() not in Path(__file__).read_text(encoding="utf-8")


@pytest.mark.parametrize("generation", ("previous", "current"))
def test_entire_native_descriptor_generation_through_public_verification(
    generation: str, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """Refuse the full previous descriptor and retain current-source consistency separately.

    Parameters
    ----------
    generation : str
        Exact whole historical descriptor or the complete actual current generation.
    tmp_path : Path
        Owned whole original source/Clock/method inputs and a genuine bounded file Resolver.
    capfd : pytest.CaptureFixture
        Native public workflow output capture, without a substituted observation/provider.

    Notes
    -----
    The previous whole descriptor retains its own source generation. Each current
    row must match the entire actual installed file, including newly added modules.
    Matching current source reaches the pending
    V2 state refusal; it supplies no qualified Clock, method, authority or class.
    """
    previous = _PREVIOUS.read_bytes()
    assert _frozen_pin_mismatches(previous, _PREVIOUS_PIN) == []
    package = files("evidence_manifest_toolkit")
    current = package.joinpath("_native_launch_implementation.json").read_bytes()
    old = _object(json.loads(previous))
    new = _object(json.loads(current))
    assert set(old) == set(new) == {"method_id", "method_version", "implementation_files"}
    assert old["method_id"] == new["method_id"] == "whole_native_launch_source_interpretation"
    assert old["method_version"] == new["method_version"] == "1"
    old_rows = [_object(row) for row in _array(old["implementation_files"])]
    new_rows = [_object(row) for row in _array(new["implementation_files"])]
    assert len(old_rows) == 149
    names = [_text(row["filename"]) for row in new_rows]
    assert names == sorted(set(names))
    old_cli = next(row for row in old_rows if row["filename"] == "_cli_operations.py")
    new_cli = next(row for row in new_rows if row["filename"] == "_cli_operations.py")
    assert old_cli["sha256"] != new_cli["sha256"]
    for row in new_rows:
        raw = package.joinpath(*_text(row["filename"]).split("/")).read_bytes()
        assert str(len(raw)) == row["byte_length"]
        assert hashlib.sha256(raw).hexdigest() == row["sha256"]
    selected = previous if generation == "previous" else current
    selected_ref = BlobRef(
        "sha256:" + hashlib.sha256(selected).hexdigest(),
        str(len(selected)),
        "application/json",
        "raw_bytes",
    )
    calls: list[tuple[BlobRef | str, int]] = []
    assert_whole_clock_source_workflow(
        "native_binding_installation_descriptor_changed"
        if generation == "previous"
        else "native_binding_matching",
        tmp_path,
        capfd,
        launcher_implementation_bytes=selected,
        resolver_calls=calls,
    )
    assert selected_ref in {reference for reference, _ in calls}
    assert all(type(cap) is int and cap > 0 for _, cap in calls)
    assert _PREVIOUS.read_bytes() == previous
    assert package.joinpath("_native_launch_implementation.json").read_bytes() == current
