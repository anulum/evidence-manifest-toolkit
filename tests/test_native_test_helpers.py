# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance
"""Exercise the shared helper that reads the system-call records of native test children."""

from pathlib import Path

from tests.conftest import traced_calls

INTERLEAVED = b"""\
1982373 execve("/bin/sh", ["/bin/sh"], 0x7fffab3c7d98 /* 48 vars */) = 0
1982375 execve("/usr/bin/true", ["/usr/bin/true"], 0x56749e762e88 /* 48 vars */ <unfinished ...>
1982374 execve("/usr/bin/git", ["/usr/bin/git"], 0x56749e762e88 /* 48 vars */ <unfinished ...>
1982375 <... execve resumed>)           = 0
1982375 +++ exited with 0 +++
1982374 <... execve resumed>)           = 0
1982373 wait4(-1,  <unfinished ...>
1982380 <... read resumed>"", 1)            = 0
"""
"""Lines in the form of strace 6.8, shortened: two children start together, the last call runs."""


def test_traced_calls_join_what_another_process_interrupted(tmp_path: Path) -> None:
    """A call that strace split has its result on its own line; one that still runs has none."""
    trace = tmp_path / "interleaved.trace"
    assert traced_calls(trace) == []
    trace.write_bytes(INTERLEAVED)
    lines = traced_calls(trace)
    assert [line.split()[0] for line in lines] == [
        b"1982373",
        b"1982375",
        b"1982374",
        b"1982375",
        b"1982373",
        b"1982380",
    ]
    assert lines[1].endswith(b"/* 48 vars */)           = 0")
    assert b'"/usr/bin/git"' in lines[2] and lines[2].endswith(b"/* 48 vars */)           = 0")
    assert lines[3] == b"1982375 +++ exited with 0 +++"
    assert lines[4] == b"1982373 wait4(-1,  <unfinished ...>"
    assert lines[5] == b'1982380 <... read resumed>"", 1)            = 0'
