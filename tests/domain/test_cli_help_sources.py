# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — command-line help

"""Print the command-line help and exit successfully, for the command and each operation.

Each case runs the real ``python -m evidence_manifest_toolkit`` process with ``--help``. The
help text goes to standard output, nothing goes to standard error, and the exit status is 0.
No input file is read and no report is written.
"""

from pathlib import Path

import pytest
from tests.domain.test_cli_evidence_sources import _run


@pytest.mark.parametrize(
    "operation",
    ((), ("seal",), ("verify",), ("verify-self-bound",), ("inspect",), ("diff",)),
    ids=("emt", "seal", "verify", "verify-self-bound", "inspect", "diff"),
)
def test_help_is_printed_and_the_command_succeeds(
    tmp_path: Path, operation: tuple[str, ...]
) -> None:
    """``--help`` prints the usage of the command or operation and exits with status 0.

    Parameters
    ----------
    tmp_path : Path
        Owned temporary directory, which stays empty.
    operation : tuple of str
        The operation whose help is asked for; the command itself when empty.
    """
    result = _run([*operation, "--help"], tmp_path)
    assert (result.returncode, result.stderr) == (0, b"")
    usage = " ".join(("usage: emt", *operation)).encode("ascii")
    assert result.stdout.startswith(usage)
    assert list(tmp_path.iterdir()) == []
