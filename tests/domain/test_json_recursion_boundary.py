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
process without it. A second test lowers the interpreter's limit between the two steps, as
a host program may do at any time.
"""

import os
import subprocess
import sys

from tests.conftest import CHILD_SECONDS, SOURCE, source_python

_ENVIRONMENT = {**os.environ, "PYTHONPATH": str(SOURCE / "src")}
_PROGRAM = """
from evidence_manifest_toolkit import InputRefused, Limits, canonicalize_json

LIMITS = Limits(4194304, 4194304, 67108864, 2048, 32, 100000)


def refusal(depth):
    try:
        canonicalize_json(b"[" * depth + b'"\\\\u0001"' + b"]" * depth, limits=LIMITS)
    except InputRefused as error:
        return error
    return None


admitted, refused = 0, 2000
while refused - admitted > 1:
    middle = (admitted + refused) // 2
    if refusal(middle) is None:
        admitted = middle
    else:
        refused = middle
error = refusal(refused)
place = error.__traceback__
while place.tb_next is not None:
    place = place.tb_next
print(place.tb_frame.f_code.co_name, error.reason.code, type(error.__cause__).__name__)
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


def test_exhaustion_of_the_canonical_writer_is_a_limit_refusal() -> None:
    """The first refused depth passes the parser and is refused by the canonical writer."""
    result = subprocess.run(
        [sys.executable, "-B", "-c", _PROGRAM],
        env=_ENVIRONMENT,
        capture_output=True,
        timeout=CHILD_SECONDS,
        check=False,
    )
    assert (result.returncode, result.stderr) == (0, b"")
    assert result.stdout == b"canonicalize_json limit_exceeded RecursionError\n"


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
