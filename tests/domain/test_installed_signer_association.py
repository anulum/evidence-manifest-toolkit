# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the signed command of an installation that owns a signer

"""Complete the signed command in an installation that associates a signer with the request.

The package copy differs from the published package only in ``_signer_associations.py``,
which associates the original command's descriptor with the published RFC 8032 section 7.1
test 2 key. That key is a public test vector and no operational or qualified signer.
"""

import json
from pathlib import Path

import pytest
from tests.domain.package_copy_inputs import PACKAGE, package_copy, run_copy
from tests.domain.test_signed_sealing_sources import _RFC8032_TEST_2, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture

_SOURCE = Path(__file__).parent / "fixtures/cli-signer-empty-installation-source.json"
_ASSOCIATION = """
from Crypto.Signature import eddsa


class _TestKey:
    def __init__(self) -> None:
        self._key = eddsa.import_private_key(bytes.fromhex("{seed}"))

    @property
    def public_key(self) -> bytes:
        return self._key.public_key().export_key(format="raw")

    def sign(self, message: bytes) -> bytes:
        return eddsa.new(self._key, "rfc8032").sign(message)


_DESCRIPTOR = SignerConfig(
    adapter_ref={adapter!r},
    signer_key_id={key_id!r},
    public_key=_TestKey().public_key,
    profile_id="evidence_manifest_toolkit.jcs_sha256_ed25519.v1",
)
INSTALLATION = MappingProxyType({{_DESCRIPTOR.adapter_ref: Association(_DESCRIPTOR, _TestKey())}})
"""


@pytest.mark.parametrize("matching", (True, False), ids=("matching", "another-key-identity"))
def test_a_signed_command_uses_only_the_matching_association(
    tmp_path: Path, fixture: _Fixture, matching: bool
) -> None:
    """The associated signer completes the command; a descriptor that differs signs nothing.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    fixture : _Fixture
        Original library inputs, whose evidence envelope the command reproduces.
    matching : bool
        Whether the installation's descriptor equals the caller's.
    """
    source = json.loads(_SOURCE.read_bytes())
    for name, token in source["exact_original_files_hex"].items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes.fromhex(token))
    output = tmp_path / "out"
    output.mkdir()
    descriptor = json.loads((tmp_path / "configs/signer-config.json").read_bytes())
    module = (PACKAGE / "_signer_associations.py").read_text(encoding="utf-8")
    module += _ASSOCIATION.format(
        seed=_RFC8032_TEST_2,
        adapter=descriptor["adapter_ref"],
        key_id=descriptor["signer_key_id"] if matching else "ed25519:" + "0" * 64,
    )
    root = package_copy(tmp_path, {"_signer_associations.py": module.encode("utf-8")})
    arguments = [
        str(tmp_path / value) if (tmp_path / value).exists() or value.startswith("out/") else value
        for value in source["argv"]
    ]
    result = run_copy(root, "-m", "evidence_manifest_toolkit", *arguments)
    assert result.stderr == b""
    if matching:
        assert result.returncode == 0
        (sealed,) = output.iterdir()
        assert (sealed / "envelope.json").read_bytes() == fixture.evidence
        assert (sealed / "content.json").read_bytes() == fixture.content
        references = json.loads((sealed / "refs.json").read_bytes())
        assert set(references) == {"content_ref", "envelope_ref"}
    else:
        assert result.returncode == 4
        (reason,) = json.loads(result.stdout)["reasons"]
        assert (reason["code"], reason["pointer"]) == (
            "configuration_error",
            "/signer/signer_key_id",
        )
        assert list(output.iterdir()) == []
