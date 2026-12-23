# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — unusable installed signature providers and arguments

"""Refuse an installed point provider the verifier was not selected for, or that is damaged.

Each child process imports the real verifier with a copy of the installed provider first on
its path. An unchanged copy verifies the published vector; a copy of another version, and a
copy whose point arithmetic is damaged, are refused as one configuration error.
"""

import os
import shutil
import subprocess
from pathlib import Path

import Crypto
import pytest
from tests.conftest import CHILD_SECONDS, source_python

from evidence_manifest_toolkit._native_signature import NativeVerifier

_SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src"
_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
_PRIME = 2**255 - 19
_CURVE_D = -121665 * pow(121666, -1, _PRIME) % _PRIME
_PROGRAM = """import Crypto
from evidence_manifest_toolkit import ConfigurationError
from evidence_manifest_toolkit._signature_provider import initialize_verifier

print(Crypto.__file__)
try:
    print(initialize_verifier().provider_version)
except ConfigurationError as error:
    print(error.reason.code, error.reason.pointer, error.reason.detail)
    print(error.__cause__)
"""
_REFUSED = (
    "configuration_error None A conforming local verifier for the required signature profile "
    "is unavailable."
)


@pytest.mark.parametrize(
    ("name", "original", "changed", "expected"),
    (
        ("__init__.py", "", "", ["4.8.0"]),
        (
            "__init__.py",
            '= (4, 8, "0")',
            '= (4, 7, "0")',
            [_REFUSED, "Unsupported local point provider version."],
        ),
        (
            "PublicKey/_point.py",
            "return self == self.point_at_infinity()",
            "return self != self.point_at_infinity()",
            [_REFUSED, "Local point provider initialization failed."],
        ),
    ),
    ids=("unchanged", "another-version", "damaged-arithmetic"),
)
def test_only_the_selected_working_provider_initializes(
    tmp_path: Path, name: str, original: str, changed: str, expected: list[str]
) -> None:
    """The verifier starts with an unchanged provider and with no other copy of it.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the provider copy.
    name : str
        The provider file the copy changes.
    original, changed : str
        Its one changed text; both are empty for the unchanged copy.
    expected : list of str
        The lines the child prints after the provider's path.
    """
    copy = tmp_path / "Crypto"
    shutil.copytree(
        Path(Crypto.__file__).parent, copy, ignore=shutil.ignore_patterns("__pycache__")
    )
    source = (copy / name).read_text(encoding="utf-8")
    if original:
        assert source.count(original) == 1
        (copy / name).write_text(source.replace(original, changed), encoding="utf-8")
    result = subprocess.run(
        source_python("-B", "-c", _PROGRAM),
        cwd=_SOURCE_ROOT,
        env={**os.environ, "PYTHONPATH": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stderr) == (0, "")
    assert result.stdout.splitlines() == [str(copy / "__init__.py"), *expected]


def test_a_key_or_signature_of_another_type_or_length_never_verifies() -> None:
    """A short key is not a point, and an argument that is not bytes verifies nothing."""
    verifier = NativeVerifier()
    assert verifier.public_key_valid(_KEY)
    assert not verifier.public_key_valid(_KEY[:-1])
    for arguments in ((_KEY.hex(), b"", bytes(64)), (_KEY, "", bytes(64)), (_KEY, b"", None)):
        assert not verifier.verify(*arguments)


@pytest.mark.parametrize("sign", (0, 1))
def test_a_key_with_a_small_coordinate_is_admitted_exactly_when_it_is_a_point(sign: int) -> None:
    """Every small y is a key exactly when RFC 8032 decodes it to a point of large order.

    The expected answer comes from integers alone: x^2 = (y^2 - 1) / (d y^2 + 1) must be a
    square modulo the field prime. The same y written with the prime added is never a key.

    Parameters
    ----------
    sign : int
        The parity bit of x in the encoding.
    """
    verifier = NativeVerifier()
    for y in range(2, 64):
        ratio = (y * y - 1) * pow(_CURVE_D * y * y + 1, -1, _PRIME) % _PRIME
        a_point = pow(ratio, (_PRIME - 1) // 2, _PRIME) == 1
        encoded = (y | sign << 255).to_bytes(32, "little")
        assert (y, verifier.public_key_valid(encoded)) == (y, a_point)
    for y in (0, 1, _PRIME - 1, *range(_PRIME, 2**255)):
        assert not verifier.public_key_valid((y | sign << 255).to_bytes(32, "little"))
