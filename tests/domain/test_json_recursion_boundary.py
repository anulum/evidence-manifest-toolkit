# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — nesting that the parser admits and the canonical writer does not

"""Refuse nesting that exhausts the canonical writer after the strict parser admitted it.

An escaped string needs one more call in the canonical writer than in the parser. At one
exact depth the parser therefore still succeeds while the writer runs out of recursion.
Coverage's own tracing uses up that one call, so the test of the exact depth runs in a
process without it. The two readers of a detached envelope write its canonical form before
they look at its members, so they meet the same depth. The console command shows it for the
envelope of the first schema version. The reader of its successor is called directly, because
the command reaches it only behind a prepared native launch. Another test lowers the
interpreter's limit between the two steps, as a host program may do at any time.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from tests.conftest import CHILD_SECONDS, SOURCE, source_python
from tests.domain.test_cli_evidence_sources import _inputs, _source

_ENVIRONMENT = {**os.environ, "PYTHONPATH": str(SOURCE / "src")}
_PROGRAM = """
import sys

from evidence_manifest_toolkit import InputRefused, Limits, canonicalize_json
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._successor_envelopes import parse_successor_envelope

LIMITS = Limits(4194304, 4194304, 67108864, 2048, 32, 100000)
READERS = {
    "canonical": lambda data: canonicalize_json(data, limits=LIMITS),
    "successor-envelope": lambda data: parse_successor_envelope(
        data, context="ordinary_statement", budget=ReferenceBudget(LIMITS)
    ),
}


def refusal(depth):
    try:
        READERS[sys.argv[1]](b"[" * depth + b'"\\\\u0001"' + b"]" * depth)
    except InputRefused as error:
        return error if error.reason.code == "limit_exceeded" else None
    return None


admitted, refused = 0, 2000
while refused - admitted > 1:
    middle = (admitted + refused) // 2
    if refusal(middle) is None:
        admitted = middle
    else:
        refused = middle
for depth in range(refused, refused + 16):
    assert refusal(depth) is not None, depth
error = refusal(refused)
place = error.__traceback__
while place.tb_next is not None:
    place = place.tb_next
print(place.tb_frame.f_code.co_name, error.reason.code, type(error.__cause__).__name__)
"""
_COMMAND = """
import json
import os
import sys
from pathlib import Path

from evidence_manifest_toolkit._cli import main

arguments = sys.argv[1:]
envelope = Path(arguments[arguments.index("--signature") + 1])
answered = envelope.with_name("answer.json")


def code(depth):
    envelope.write_bytes(b"[" * depth + b'"\\\\u0001"' + b"]" * depth)
    output = os.dup(1)
    with answered.open("wb") as answer:
        os.dup2(answer.fileno(), 1)
        main(arguments)
        os.dup2(output, 1)
    os.close(output)
    return json.loads(answered.read_bytes())["reasons"][0]["code"]


admitted, refused = 1, 2000
while refused - admitted > 1:
    middle = (admitted + refused) // 2
    if code(middle) == "limit_exceeded":
        refused = middle
    else:
        admitted = middle
print(sorted({code(depth) for depth in range(refused - 4, refused)}))
print(sorted({code(depth) for depth in range(refused, refused + 16)}))
"""
_LOWERED = """
import sys

from evidence_manifest_toolkit import InputRefused, Limits, _json, canonicalize_json

LIMITS = Limits(4194304, 4194304, 67108864, 2048, 32, 100000)
DATA = b"[" * 300 + b"0" + b"]" * 300
events = sys.monitoring


def lower(code, offset, value):
    frame, depth = sys._getframe(), 0
    while frame is not None:
        frame, depth = frame.f_back, depth + 1
    sys.setrecursionlimit(depth + 100)
    return events.DISABLE


assert canonicalize_json(DATA, limits=LIMITS) == DATA
events.use_tool_id(4, "exact-moment")
events.register_callback(4, events.events.PY_RETURN, lower)
events.set_local_events(4, _json.acquire_document.__code__, events.events.PY_RETURN)
try:
    canonicalize_json(DATA, limits=LIMITS)
except InputRefused as error:
    sys.setrecursionlimit(1000)
    print(error.reason.code, type(error.__cause__).__name__)
"""


@pytest.mark.parametrize("reader", ["canonical", "successor-envelope"])
def test_exhaustion_of_the_canonical_writer_is_a_limit_refusal(reader: str) -> None:
    """The first refused depth passes the parser and is refused by the canonical writer.

    Every one of the next depths is refused in the same way.

    Parameters
    ----------
    reader : str
        The reader that writes the canonical form of the whole document.
    """
    result = subprocess.run(
        [sys.executable, "-B", "-c", _PROGRAM, reader],
        env=_ENVIRONMENT,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stderr) == (0, b"")
    assert result.stdout == b"write_canonical limit_exceeded RecursionError\n"


def test_the_command_names_the_limit_for_an_envelope_of_every_greater_depth(
    tmp_path: Path,
) -> None:
    """`verify` refuses an envelope's shape up to one depth and its nesting from there on.

    Parameters
    ----------
    tmp_path : Path
        Owned command directory.
    """
    arguments = _inputs(_source("verify-current-whole-fixture"), tmp_path)
    limits = Path(arguments[arguments.index("--limits") + 1])
    limits.write_text(json.dumps({**json.loads(limits.read_bytes()), "max_json_depth": 100000}))
    report = tmp_path / "report.json"
    result = subprocess.run(
        [sys.executable, "-B", "-c", _COMMAND, *arguments, "--report", str(report)],
        env=_ENVIRONMENT,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stderr) == (0, b"")
    assert result.stdout == b"['invalid_schema']\n['limit_exceeded']\n"
    assert not report.exists()


def test_a_limit_lowered_after_parsing_is_a_limit_refusal() -> None:
    """A document that both steps admit is refused when the writer's recursion shrinks."""
    result = subprocess.run(
        source_python("-B", "-c", _LOWERED),
        env=_ENVIRONMENT,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stderr) == (0, b"")
    assert result.stdout == b"limit_exceeded RecursionError\n"
