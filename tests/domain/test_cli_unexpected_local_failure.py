# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — a local failure outside the toolkit's own refusals

"""Report a local failure outside the toolkit's own refusals as an unavailable implementation.

The command line turns each toolkit refusal into its own reason. Any other exception during an
operation becomes one configuration reason without a pointer: the local operation
implementation is unavailable. The real ``verify-self-bound`` command draws its request
identifier from the operating system's random source after it has staged its identity
sources. Under the pinned strace that single ``getrandom`` call fails with ``EIO``, and Python
raises ``OSError``, which is not a toolkit refusal. The command then exits with status 4 and
that one reason, writes nothing to standard error and leaves no report.

The failing call is located in an unfaulted trace of the same launch, which exits 0: it is
the main process's first 16-byte ``getrandom`` after the launch first opens its packaged
entry-observation method.
"""

import json
from fractions import Fraction
from pathlib import Path

from tests.conftest import actual_strace as actual_strace
from tests.conftest import traced_calls
from tests.domain.self_bound_inputs import self_bound_inputs
from tests.domain.test_entry_method_read_faults import _METHOD, _command, _launch

from evidence_manifest_toolkit._clock_verdict import CHECK_IDS

_QUALIFIED = Fraction(15, 1_000_000)


def _request_id_draw(trace: list[bytes]) -> int:
    """Return the ordinal of the main process's ``getrandom`` that draws the request identifier.

    Parameters
    ----------
    trace : list of bytes
        An unfaulted ``strace -f`` trace of ``openat`` and ``getrandom``, one call per line,
        each line led by its process identifier.

    Returns
    -------
    int
        The one-based ordinal among the main process's ``getrandom`` calls.
    """
    main = trace[0].split(b" ", 1)[0]
    own = [line for line in trace if line.split(b" ", 1)[0] == main]
    opened = next(index for index, line in enumerate(own) if str(_METHOD).encode() in line)
    draws = [index for index, line in enumerate(own) if b" getrandom(" in line]
    request = next(i for i in draws if i > opened and own[i].endswith(b", 16, 0) = 16"))
    return draws.index(request) + 1


def test_an_unexpected_local_failure_is_an_unavailable_implementation(
    tmp_path: Path, actual_strace: Path
) -> None:
    """A failed draw of the request identifier ends the launch with the catch-all reason.

    Parameters
    ----------
    tmp_path : Path
        Owned launch directory.
    actual_strace : Path
        The pinned strace.
    """
    checks = dict.fromkeys(CHECK_IDS, "pass")
    unfaulted, faulted = tmp_path / "unfaulted", tmp_path / "faulted"
    unfaulted.mkdir()
    faulted.mkdir()
    tracing = [str(actual_strace), "-f", "-qq", "-yy", "-s", "256", "-e", "trace=openat,getrandom"]

    first = self_bound_inputs(unfaulted, rate=_QUALIFIED, declared_checks=checks)
    plain = unfaulted / "trace"
    result = _launch(
        [*tracing, "-o", str(plain)], _command(first, unfaulted / "report.json"), unfaulted
    )
    assert (result.returncode, result.stderr) == (0, b"")
    ordinal = _request_id_draw(traced_calls(plain))

    case = self_bound_inputs(faulted, rate=_QUALIFIED, declared_checks=checks)
    report = faulted / "report.json"
    trace = faulted / "trace"
    fault = ["-e", f"inject=getrandom:error=EIO:when={ordinal}"]
    result = _launch([*tracing, *fault, "-o", str(trace)], _command(case, report), faulted)
    reason = {
        "claim_id": None,
        "code": "configuration_error",
        "detail": "Local operation implementation is unavailable.",
        "pointer": None,
        "subject_digest": None,
    }
    expected = json.dumps(
        {"operation": "verify-self-bound", "reasons": [reason]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    assert (result.returncode, result.stdout, result.stderr) == (4, expected, b"")
    injected = [line for line in traced_calls(trace) if b"(INJECTED)" in line]
    assert len(injected) == 1
    assert b" getrandom(" in injected[0] and b", 16, 0)" in injected[0] and b"EIO" in injected[0]
    assert not report.exists()
