# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — reproduction of the maintained JCS dependency wheel

"""Rebuild the maintained ``rfc8785`` wheel from the exact upstream wheel.

``tests/fixtures`` holds the unchanged upstream 0.1.4 wheel that PyPI publishes. The builder
must reproduce the vendored wheel byte for byte and refuse every other source or name.
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import CHILD_SECONDS, SOURCE, source_python
from vendor_rfc8785 import build_wheel

UPSTREAM = SOURCE / "tests/fixtures/rfc8785-0.1.4-py3-none-any.whl"
NAME = "rfc8785-0.1.4+emt.1-py3-none-any.whl"
VENDORED = SOURCE / "vendor/rfc8785" / NAME
REFUSAL = b"The selected dependency wheel could not be built.\n"
_CANONICALISE = """
import json, sys
sys.path.insert(0, sys.argv[1])
import rfc8785
assert rfc8785.__file__.startswith(sys.argv[1]), rfc8785.__file__
print(rfc8785.__version__)
for value in json.load(sys.stdin):
    print(rfc8785.dumps(value).hex())
"""
_VALUES = (
    {"b": 1, "a": [True, False, None], "\u20ac": "\u00f6", "\U0001f600": "\ufb33"},
    [0.0, -0.0, 1e21, 1e-7, 333333333.3333333, 5e-324, 1.7976931348623157e308, 9007199254740991],
    {"\u0080": "\b\t\n\f\r", "\x0f": '"\\/', "": {}, "nested": [[], [{}]]},
    "".join(map(chr, range(0xD800))),
)


def _build(upstream: Path, destination: Path) -> subprocess.CompletedProcess[bytes]:
    """Run the builder as the documented command.

    Parameters
    ----------
    upstream : Path
        The source wheel.
    destination : Path
        The wheel to write.

    Returns
    -------
    subprocess.CompletedProcess
        The completed process.
    """
    return subprocess.run(
        source_python("tools/vendor_rfc8785.py", str(upstream), str(destination)),
        cwd=SOURCE,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )


def test_the_upstream_wheel_rebuilds_the_vendored_wheel(tmp_path: Path) -> None:
    """The pinned upstream wheel gives exactly the vendored bytes, and no file is overwritten.

    Parameters
    ----------
    tmp_path : Path
        Owned output directory.
    """
    provenance = json.loads((SOURCE / "vendor/rfc8785/source-provenance.json").read_bytes())
    assert hashlib.sha256(UPSTREAM.read_bytes()).hexdigest() == provenance["upstream_wheel_sha256"]
    built = _build(UPSTREAM, tmp_path / NAME)
    assert (built.returncode, built.stderr) == (0, b"")
    assert built.stdout.decode("ascii").strip() == provenance["local_wheel_sha256"]
    assert (tmp_path / NAME).read_bytes() == VENDORED.read_bytes()
    again = _build(UPSTREAM, tmp_path / NAME)
    assert (again.returncode, again.stdout, again.stderr) == (1, b"", REFUSAL)
    assert (tmp_path / NAME).read_bytes() == VENDORED.read_bytes()


def test_the_upstream_wheel_writes_the_same_canonical_bytes() -> None:
    """An installation with the wheel of the public index writes what the maintained build writes."""
    versions, results = [], []
    for wheel in (UPSTREAM, VENDORED):
        child = subprocess.run(
            [sys.executable, "-B", "-I", "-c", _CANONICALISE, str(wheel)],
            input=json.dumps(_VALUES).encode("ascii"),
            capture_output=True,
            timeout=CHILD_SECONDS,
            check=False,
        )
        assert (child.returncode, child.stderr) == (0, b"")
        version, *lines = child.stdout.decode("ascii").splitlines()
        versions.append(version)
        results.append(lines)
    assert versions == ["0.1.4", "0.1.4+emt.1"]
    assert results[0] == results[1] and len(results[0]) == len(_VALUES)
    assert all(map(bytes.fromhex, results[0]))


@pytest.mark.parametrize("case", ("other-wheel", "other-name", "missing-source"))
def test_another_source_or_name_builds_nothing(tmp_path: Path, case: str) -> None:
    """A different wheel, output name or a missing source ends with the fixed refusal.

    Parameters
    ----------
    tmp_path : Path
        Owned output directory.
    case : str
        The wrong argument.
    """
    upstream = {"other-wheel": VENDORED, "missing-source": tmp_path / "absent.whl"}
    name = "rfc8785-0.1.4-py3-none-any.whl" if case == "other-name" else NAME
    refused = _build(upstream.get(case, UPSTREAM), tmp_path / name)
    assert (refused.returncode, refused.stdout, refused.stderr) == (1, b"", REFUSAL)
    assert not list(tmp_path.iterdir())
    with pytest.raises(FileNotFoundError if case == "missing-source" else ValueError):
        build_wheel(upstream.get(case, UPSTREAM), tmp_path / name)
    assert not list(tmp_path.iterdir())
