# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the command line's configuration files

"""Refuse every malformed configuration file of the command line at its configuration field.

The real ``verify`` and signed ``seal`` processes read the caller's limits, registry, trust,
policy, signing request and signer configuration from files. Each case changes one file of
an original command, runs the process, and expects exit status 4 with exactly one located
configuration reason and no report or sealed output.
"""

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest
from tests.conftest import CHILD_SECONDS, source_python
from tests.domain.test_cli_evidence_sources import _inputs, _run, _source

_SIGNED_SOURCE = Path(__file__).parent / "fixtures/cli-signer-empty-installation-source.json"
_PATH_OPTIONS = frozenset(
    {
        "--content",
        "--registry",
        "--objects",
        "--limits",
        "--output",
        "--signing-request",
        "--signer-config",
        "--trust",
    }
)


def _refusal(operation: str, pointer: str) -> bytes:
    """Return the complete transport of one located configuration refusal.

    Parameters
    ----------
    operation : str
        The command.
    pointer : str
        The configuration field.

    Returns
    -------
    bytes
        The expected standard output.
    """
    reason = {
        "claim_id": None,
        "code": "configuration_error",
        "detail": "Invalid local configuration.",
        "pointer": pointer,
        "subject_digest": None,
    }
    value = {"operation": operation, "reasons": [reason]}
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _changed(path: Path, change: Callable[[Any], Any]) -> None:
    """Replace a configuration file with a changed value, or with given raw bytes.

    Parameters
    ----------
    path : Path
        The configuration file.
    change : callable
        Maps the original value to the changed value or to raw bytes.
    """
    value = change(json.loads(path.read_bytes()))
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode("ascii"))


_VERIFY_CASES: dict[str, tuple[str, Callable[[Any], Any], str]] = {
    "limit-not-an-integer": (
        "--limits",
        lambda v: {**v, "max_json_depth": 1.5},
        "/limits/max_json_depth",
    ),
    "limit-zero": ("--limits", lambda v: {**v, "max_json_depth": 0}, "/limits/max_json_depth"),
    "trust-not-json": ("--trust", lambda v: b"{", "/trust"),
    "trust-not-an-object": ("--trust", lambda v: [v], "/trust"),
    "trust-unknown-mode": (
        "--trust",
        lambda v: {**v, "evaluation_mode": "future"},
        "/trust/evaluation_mode",
    ),
    "trust-envelopes-not-a-list": (
        "--trust",
        lambda v: {**v, "control_envelopes": {}},
        "/trust/control_envelopes",
    ),
    "trust-envelope-not-base64url": (
        "--trust",
        lambda v: {**v, "control_envelopes": ["!!"]},
        "/trust/control_envelopes/0",
    ),
    "trust-time-not-text": (
        "--trust",
        lambda v: {**v, "evaluation_time": 3},
        "/trust/evaluation_time",
    ),
    "trust-time-not-utc": (
        "--trust",
        lambda v: {**v, "evaluation_time": "yesterday"},
        "/trust/evaluation_time",
    ),
    "trust-bootstrap-reference-malformed": (
        "--trust",
        lambda v: {**v, "bootstrap_policy_ref": {"digest": "sha256:0"}},
        "/trust/bootstrap_policy_ref",
    ),
    "policy-extra-member": ("--policy", lambda v: {**v, "extra": 1}, "/policy"),
    "policy-claims-not-a-list": (
        "--policy",
        lambda v: {**v, "required_claim_ids": "common8-author-input"},
        "/policy/required_claim_ids",
    ),
    "policy-paths-not-a-list": (
        "--policy",
        lambda v: {**v, "required_reference_paths": {}},
        "/policy/required_reference_paths",
    ),
    "policy-path-incomplete": (
        "--policy",
        lambda v: {**v, "required_reference_paths": [{"subject_digest": "sha256:0"}]},
        "/policy/required_reference_paths/0",
    ),
    "policy-instances-not-a-list": (
        "--policy",
        lambda v: {
            **v,
            "required_reference_paths": [
                {
                    "subject_digest": "sha256:0",
                    "schema_id": "evidence_manifest_toolkit.manifest.v1",
                    "path_id": "author-ref-0",
                    "instances": "/payload_ref",
                }
            ],
        },
        "/policy/required_reference_paths/0/instances",
    ),
    "registry-entries-not-a-list": (
        "--registry",
        lambda v: {**v, "entries": {}},
        "/registry/entries",
    ),
    "registry-entry-not-an-object": (
        "--registry",
        lambda v: {**v, "entries": [1, *v["entries"][1:]]},
        "/registry/entries/0",
    ),
}


@pytest.mark.parametrize("case", tuple(_VERIFY_CASES))
def test_malformed_verify_configuration_file_is_refused(tmp_path: Path, case: str) -> None:
    """A malformed limits, trust, policy or registry file refuses verify at its field.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    case : str
        The malformed file.
    """
    option, change, pointer = _VERIFY_CASES[case]
    arguments = _inputs(_source("verify-current-whole-fixture"), tmp_path)
    _changed(Path(arguments[arguments.index(option) + 1]), change)
    report = tmp_path / "report.json"
    result = _run([*arguments, "--report", str(report)], tmp_path)
    assert (result.returncode, result.stdout, result.stderr) == (
        4,
        _refusal("verify", pointer),
        b"",
    )
    assert not report.exists()


def _signed_command(directory: Path) -> list[str]:
    """Materialise the original signed seal command's files and return its arguments.

    Parameters
    ----------
    directory : Path
        Owned command directory.

    Returns
    -------
    list of str
        The command's arguments with absolute file paths.
    """
    source = cast(dict[str, Any], json.loads(_SIGNED_SOURCE.read_bytes()))
    for name, token in cast(dict[str, str], source["exact_original_files_hex"]).items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes.fromhex(token))
    (directory / "out").mkdir()
    arguments = [str(value) for value in source["argv"]]
    for index, token in enumerate(arguments[:-1]):
        if token in _PATH_OPTIONS:
            arguments[index + 1] = str(directory / arguments[index + 1])
    return arguments


_SIGNED_CASES: dict[str, tuple[str, Callable[[Any], Any], str]] = {
    "statement-fields-not-an-object": (
        "--signing-request",
        lambda v: {**v, "statement_fields": []},
        "/signing/statement_fields",
    ),
    "adapter-reference-empty": (
        "--signer-config",
        lambda v: {**v, "adapter_ref": ""},
        "/signer/adapter_ref",
    ),
    "signer-key-id-malformed": (
        "--signer-config",
        lambda v: {**v, "signer_key_id": "ed25519:not-hexadecimal"},
        "/signer/signer_key_id",
    ),
    "public-key-not-32-bytes": (
        "--signer-config",
        lambda v: {**v, "public_key": "AAAA"},
        "/signer/public_key",
    ),
    "profile-not-the-toolkit-profile": (
        "--signer-config",
        lambda v: {**v, "profile_id": "other.profile.v1"},
        "/signer/profile_id",
    ),
}


@pytest.mark.parametrize("case", tuple(_SIGNED_CASES))
def test_malformed_signing_configuration_file_is_refused(tmp_path: Path, case: str) -> None:
    """A malformed signing request or signer configuration refuses signed seal at its field.

    The refusal precedes the signer adapter, so the empty default installation is never
    consulted and nothing is sealed.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    case : str
        The malformed file.
    """
    option, change, pointer = _SIGNED_CASES[case]
    arguments = _signed_command(tmp_path)
    _changed(Path(arguments[arguments.index(option) + 1]), change)
    _refused_seal(tmp_path, arguments, pointer)


def test_a_signing_field_too_deep_for_the_interpreter_to_copy_is_refused(tmp_path: Path) -> None:
    """The caller's depth bound admits the request, and the copy of its field exhausts the recursion.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    """
    arguments = _signed_command(tmp_path)
    _changed(
        Path(arguments[arguments.index("--limits") + 1]), lambda v: {**v, "max_json_depth": 10000}
    )
    _changed(
        Path(arguments[arguments.index("--signing-request") + 1]),
        lambda v: b'{"statement_fields":{"scope":' + b"[" * 700 + b"]" * 700 + b"}}",
    )
    _refused_seal(tmp_path, arguments, "/signing/statement_fields")


def _refused_seal(tmp_path: Path, arguments: list[str], pointer: str) -> None:
    """Run the command in a process of its own and require the refusal, and no output.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    arguments : list of str
        The command.
    pointer : str
        The configuration field that the refusal names.
    """
    environment = os.environ.copy()
    for key in ("PYTHONPATH", "MYPYPATH"):
        environment.pop(key, None)
    environment.update(
        PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(tmp_path), TMP=str(tmp_path), TEMP=str(tmp_path)
    )
    result = subprocess.run(
        source_python("-B", "-m", "evidence_manifest_toolkit", *arguments),
        cwd=Path(__file__).resolve().parents[2] / "src",
        env=environment,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (
        4,
        _refusal("seal", pointer),
        b"",
    )
    assert not list((tmp_path / "out").iterdir())
