# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance

"""Validate actual public pages, native source documentation and strict rendering."""

import json
import os
import re
import signal
import subprocess
import sys
import time
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path

import pytest

from local_scaffold.documentation import verify
from local_scaffold.reports import Report
from tests.conftest import (
    CHILD_SECONDS,
    SOURCE,
    await_stop,
    held_process,
    payload,
    poll_until,
    restore,
    run_guard,
    snapshots,
    source_python,
    stop,
    traced_lines,
)
from tests.test_atomic_publication import actual_strace as actual_strace


class DialogNames(HTMLParser):
    """Inspect accessible dialog labels in the original native HTML output."""

    def __init__(self) -> None:
        """Collect labels from one independent generated public page."""
        super().__init__()
        self.names: list[str | None] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Record the authored accessible name on each actual dialog element."""
        attributes = dict(attrs)
        if attributes.get("role") == "dialog":
            self.names.append(attributes.get("aria-label"))


@pytest.mark.parametrize(
    "case",
    [
        "file-link",
        "anchor",
        "outside",
        "visible",
        "api",
        "release",
        "private",
        "asset",
        "docstring",
        "syntax",
        "funding",
        "renderer",
        "rendered-broken",
        "cache-link",
        "interface-docstring",
    ],
)
def test_public_documentation_refusals(root: Path, case: str) -> None:
    """Supply concrete invalid public input and observe the genuine guard/tool."""
    path = root / "README.md"
    text = path.read_text()
    additions = {
        "file-link": "[missing](missing.md)",
        "anchor": "[anchor](README.md#does-not-exist)",
        "outside": "[outside](../../private.md)",
        "visible": "SPDX-License-Identifier" + ": AGPL-3.0-or-later",
        "api": "emt seal is implemented",
        "release": "https://doi.org/10.1234/false",
        "private": "[private](.coordination/private.md)",
    }
    if case in additions:
        path.write_text(text + "\n" + additions[case] + "\n")
    elif case == "asset":
        (root / "docs/assets/anulum_logo.png").write_bytes(b"wrong actual logo")
    elif case in ("docstring", "syntax"):
        source = root / "tools/check_repository_metadata.py"
        source.write_text(
            source.read_text() + "\ndef undocumented() -> None:\n    return None\n"
            if case == "docstring"
            else "not valid python )\n"
        )
    elif case == "funding":
        funding = root / ".github/FUNDING.yml"
        funding.write_text(funding.read_text().replace("github: anulum", "github: foreign"))
    elif case == "renderer":
        (root / "mkdocs.yml").write_text("plugins: [not-installed]\n")
    elif case == "cache-link":
        import shutil

        shutil.rmtree(root / ".tool-cache")
        (root / ".tool-cache").symlink_to(root / "docs", target_is_directory=True)
    elif case == "interface-docstring":
        source = root / "tools/received_interface.pyi"
        source.write_text(
            (root / "tools/check_repository_metadata.py").read_text().split('"""', 1)[0]
            + '\n"""Received interface under inspection."""\n'
            + "def observed_digest(data: bytes) -> str:\n    ...\n"
        )
    else:
        (root / "docs/index.md").write_text(
            (root / "docs/index.md").read_text() + "\n::: actual_missing_reference_module\n"
        )
    payload(run_guard("documentation", root), 2)


@pytest.mark.parametrize(
    ("reference", "accepted"),
    (
        ("https://doi.org/10.5281/zenodo.25539421", True),
        ("https://doi.org/10.5281/zenodo.25539422.", True),
        ("https://doi.org/10.5281/zenodo.255394210", False),
        ("https://doi.org/10.5281/zenodo.25539421.1", False),
        ("https://doi.org/10.5281/zenodo.1", False),
        (
            "[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25539421.svg)](https://doi.org/10.5281/zenodo.25539421)",
            True,
        ),
        (
            "[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25539421.svg)](https://example.invalid/)",
            False,
        ),
        ("[![Build](https://example.invalid/build.svg)](https://example.invalid/)", False),
        (
            "[![CI](https://github.com/anulum/evidence-manifest-toolkit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/anulum/evidence-manifest-toolkit/actions/workflows/ci.yml)",
            True,
        ),
        (
            "[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/anulum)",
            True,
        ),
        (
            "[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-anulum-ffdd00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/anulum)",
            True,
        ),
        (
            "[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://spdx.org/licenses/AGPL-3.0-or-later.html)",
            True,
        ),
        (
            "[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://example.invalid/)",
            False,
        ),
        (
            "[![PyPI](https://img.shields.io/pypi/v/evidence-manifest-toolkit)](https://example.invalid/)",
            False,
        ),
    ),
    ids=(
        "all-versions",
        "this-version",
        "longer-number",
        "longer-suffix",
        "other-record",
        "badge",
        "badge-to-another-target",
        "other-badge",
        "ci-badge",
        "sponsor-badge",
        "coffee-badge",
        "licence-badge",
        "licence-badge-to-another-target",
        "package-badge",
    ),
)
def test_only_the_archived_release_doi_is_a_release_claim(
    root: Path, reference: str, accepted: bool
) -> None:
    """Accept the DOIs and the badge of the archived release and four standing badges alone."""
    path = root / "README.md"
    path.write_text(path.read_text() + "\n" + reference + "\n")
    report = payload(run_guard("documentation", root), 0 if accepted else 2)
    reasons = report["reasons"]
    assert isinstance(reasons, list)
    codes = [reason["code"] for reason in reasons if isinstance(reason, dict)]
    assert codes == ([] if accepted else ["documentation.fake-release"])


def test_real_renderer_and_empty_roster(root: Path) -> None:
    """Complete renderer acceptance includes honest empty support state."""
    before = snapshots(root)
    a = run_guard("documentation", root)
    b = run_guard("documentation", root)
    payload(a, 0)
    assert a.stdout == b.stdout
    assert snapshots(root) == before


@pytest.mark.parametrize("fault", ["missing", "modified", "malicious", "extra", "link"])
def test_received_template_refusal_prevents_execution(root: Path, fault: str) -> None:
    """Refuse actual unknown or changed executable overrides before native rendering."""
    template = root / "overrides/main.html"
    marker = root.parent / "received-template-was-executed"
    received = "{{ cycler.__init__.__globals__.os.system(" + repr("touch " + str(marker)) + ") }}"
    if fault == "missing":
        template.unlink()
    elif fault == "modified":
        template.write_text(template.read_text() + "\nReceived extra template content.\n")
    elif fault == "malicious":
        template.write_text(template.read_text() + "\n" + received + "\n")
    elif fault == "extra":
        (template.parent / "base.html").write_text(received)
    else:
        template.unlink()
        template.symlink_to(root / "docs/index.md")
    before = snapshots(root)
    value = payload(run_guard("documentation", root), 2)
    assert value["reasons"]
    assert not marker.exists()
    assert snapshots(root) == before
    assert not any(
        p.name.startswith(("renderer-", "docs-")) for p in (root / ".tool-cache").iterdir()
    )


def test_late_received_template_and_config_changes_cannot_execute(
    root: Path, tmp_path: Path, actual_strace: Path
) -> None:
    """Change template and config while the genuine renderer is stopped behind its exec."""
    cache = root / ".tool-cache"
    marker = root.parent / "late-received-template-was-executed"
    trace = tmp_path / "actual-captured-documentation-config.native-trace"
    interpreter = Path(sys.executable)
    resolved = interpreter.resolve()
    # strace -P on a link traces the link and its target and announces the resolution once.
    notice = (
        f'{actual_strace}: Requested path "{interpreter}" resolved into "{resolved}"\n'.encode()
        if resolved != interpreter
        else b""
    )
    process = subprocess.Popen(
        [
            str(actual_strace),
            "-f",
            "--seccomp-bpf",
            "--kill-on-exit",
            "-yy",
            "-s",
            "4096",
            "-o",
            str(trace),
            "-P",
            str(interpreter),
            "-e",
            "trace=execve",
            "-e",
            "inject=execve:signal=SIGSTOP",
            *source_python(
                str(SOURCE / "tools/check_documentation.py"), "--root", str(root), "--json"
            ),
        ],
        cwd=SOURCE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    tracee: int | None = None
    try:
        # strace does not stop the check itself, the program that it starts.
        tracee = await_stop(process, trace, "The renderer's exec was not observed.")
        [captured] = cache.glob("renderer-*/mkdocs.yml")
        captured_text = captured.read_text()
        assert captured_text.endswith("\n") and "docs_dir: " in captured_text
        assert captured.parent.parent == cache and not captured.is_symlink()
        assert str(root / "docs") in captured_text and str(root / "tools") in captured_text
        template = root / "overrides/main.html"
        assert (captured.parent / "overrides/main.html").read_bytes() == template.read_bytes()
        template.write_text(
            template.read_text()
            + "\n{{ cycler.__init__.__globals__.os.system("
            + repr("touch " + str(marker))
            + ") }}\n"
        )
        (root / "mkdocs.yml").write_text("plugins: [received-uninstalled-plugin]\n")
        before = snapshots(root)
        os.kill(tracee, signal.SIGCONT)
        stdout, stderr = process.communicate(timeout=CHILD_SECONDS)
        assert stderr.startswith(notice), stderr
        received = stderr.removeprefix(notice)
        payload(subprocess.CompletedProcess(process.args, process.returncode, stdout, received), 0)
        assert not marker.exists()
        assert snapshots(root) == before
        raw = trace.read_bytes()
        assert raw.count(b"execve(") == 2 and raw.count(b"--- stopped by SIGSTOP ---") == 1
    finally:
        stop(process, resume=tracee)
    assert not any(p.name.startswith(("renderer-", "docs-")) for p in cache.iterdir())


def test_real_renderer_excludes_private_documents_and_assets(root: Path, tmp_path: Path) -> None:
    """Original native rendering keeps private pages, assets and search content out."""
    private = root / "docs/internal/rendering-custody"
    private.mkdir(parents=True, exist_ok=True)
    marker = "Owner-private rendering sentinel"
    (private / "owner-review.md").write_text(
        (root / "docs/index.md").read_text().split("-->", 1)[0]
        + "-->\n\n# Private owner review\n\n"
        + marker
        + "\n"
    )
    (private / "retained-source.bin").write_bytes(b"actual private retained source bytes")
    before = snapshots(root)
    payload(run_guard("documentation", root), 0)
    output = tmp_path / "actual-public-documentation"
    rendered = subprocess.run(
        source_python(
            "-m",
            "mkdocs",
            "build",
            "--strict",
            "--config-file",
            str(root / "mkdocs.yml"),
            "--site-dir",
            str(output),
        ),
        cwd=SOURCE,
        capture_output=True,
        timeout=CHILD_SECONDS,
    )
    assert rendered.returncode == 0, rendered.stderr.decode()
    assert not (output / "internal").exists()
    for name in (
        "index.html",
        "ARCHITECTURE/index.html",
        "validation-tooling/index.html",
        "THREAT_MODEL/index.html",
        "adr/0001-repository-boundary/index.html",
    ):
        assert (output / name).is_file()
        observed_page = DialogNames()
        observed_page.feed((output / name).read_text())
        assert observed_page.names == ["Search"], name
    search = json.loads((output / "search/search_index.json").read_bytes())
    assert all(not item["location"].startswith("internal/") for item in search["docs"])
    assert marker not in (output / "search/search_index.json").read_text()
    assert snapshots(root) == before


@pytest.mark.parametrize(
    "destination",
    ["#evidence-manifest-toolkit", "docs/assets/anulum_logo.png#xywh=0,0,10,10"],
)
def test_real_local_anchors_and_media_fragments(root: Path, destination: str) -> None:
    """Accept genuine same-page anchors and non-Markdown media destinations."""
    path = root / "README.md"
    path.write_text(path.read_text() + "\n[Observed local target](" + destination + ")\n")
    before = snapshots(root)
    payload(run_guard("documentation", root), 0)
    assert snapshots(root) == before


def test_actual_documentation_interruption_cleans_owned_output(root: Path) -> None:
    """Interrupt the real public renderer operation and preserve its owned inputs."""
    before = snapshots(root)
    process = subprocess.Popen(
        source_python(str(SOURCE / "tools/check_documentation.py"), "--root", str(root), "--json"),
        cwd=SOURCE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + CHILD_SECONDS
        while not list((root / ".tool-cache").glob("docs-*")):
            assert process.poll() is None, "Renderer exited before the interruption boundary."
            assert time.monotonic() < deadline
            time.sleep(0.01)
        os.kill(process.pid, signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=CHILD_SECONDS)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=CHILD_SECONDS)
    value = payload(
        subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr), 3
    )
    reasons = value["reasons"]
    assert isinstance(reasons, list)
    assert any(isinstance(reason, dict) and reason["code"] == "interrupted" for reason in reasons)
    assert not list((root / ".tool-cache").glob("docs-*"))
    assert snapshots(root) == before


@pytest.mark.parametrize("signum", ["SIGTERM", "SIGINT"])
def test_actual_event_loop_startup_interruption_has_no_resource_warnings(
    root: Path, tmp_path: Path, actual_strace: Path, signum: str
) -> None:
    """A real signal at native loop socket creation leaves no output or warnings."""
    before = snapshots(root)
    trace = tmp_path / (signum + "-loop-startup.native-trace")
    result = subprocess.run(
        [
            str(actual_strace),
            "-qq",
            "-o",
            str(trace),
            "-e",
            "trace=socketpair,rt_sigprocmask,execve,close",
            "-e",
            "inject=socketpair:signal=" + signum + ":when=1",
            *source_python(
                str(SOURCE / "tools/check_documentation.py"), "--root", str(root), "--json"
            ),
        ],
        cwd=SOURCE,
        capture_output=True,
        timeout=CHILD_SECONDS,
    )
    value = payload(result, 3)
    assert value["reasons"] == [
        {
            "code": "interrupted",
            "location": None,
            "detail": "Required local infrastructure condition failed: interrupted.",
        }
    ]
    raw = trace.read_bytes()
    assert b"socketpair(" in raw and signum.encode() in raw
    assert b"mkdocs" not in raw
    assert snapshots(root) == before
    assert not list((root / ".tool-cache").glob("docs-*"))


@pytest.mark.parametrize("fault", ["missing-index", "private-directory", "private-symlink"])
def test_actual_renderer_success_with_missing_output_is_refused(
    root: Path, fault: str, tmp_path: Path, actual_strace: Path
) -> None:
    """Observe actual index close and refuse changed output after native success."""
    cache = root / ".tool-cache"
    before = snapshots(root)
    trace = tmp_path / (fault + "-actual-renderer-output.native-trace")
    process = subprocess.Popen(
        [
            str(actual_strace),
            "-f",
            "--seccomp-bpf",
            "--kill-on-exit",
            "-yy",
            "-s",
            "4096",
            "-o",
            str(trace),
            "-e",
            "trace=execve,close,exit_group",
            "-e",
            "inject=exit_group:delay_enter=2s",
            *source_python(
                str(SOURCE / "tools/check_documentation.py"), "--root", str(root), "--json"
            ),
        ],
        cwd=SOURCE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    renderer_pid = -1
    try:

        def index_closed() -> bool:
            """Change the rendered output once the renderer closes its written index."""
            nonlocal renderer_pid
            lines = traced_lines(trace)
            closes = [
                line
                for line in lines
                if "close(" in line
                and str(cache) + "/docs-" in line
                and "/index.html>" in line
                and "= 0" in line
            ]
            if not closes:
                assert process.poll() is None, lines
                return False
            renderer_pid = int(closes[0].split()[0])
            index = Path(closes[0].split("<", 1)[1].split(">", 1)[0])
            directory = index.parent
            # The renderer ends two seconds later at the earliest; its caller waits stopped.
            with held_process(int(lines[0].split()[0])):
                assert directory.parent == cache and not directory.is_symlink()
                assert index.is_file() and index.stat().st_size > 0
                if fault == "missing-index":
                    index.unlink()
                elif fault == "private-directory":
                    (directory / "internal").mkdir()
                    (directory / "internal/retained-owner-record.txt").write_bytes(
                        b"actual retained private output bytes"
                    )
                else:
                    (directory / "internal").symlink_to(directory / "absent-private-target")
            return True

        poll_until(
            index_closed, "Actual renderer index close was not observed.", seconds=CHILD_SECONDS
        )
        stdout, stderr = process.communicate(timeout=CHILD_SECONDS)
        value = payload(
            subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr), 2
        )
        code = (
            "documentation.renderer-failure"
            if fault == "missing-index"
            else "documentation.private-plan"
        )
        assert value["reasons"] == [
            {
                "code": code,
                "location": "docs/index.md" if fault == "missing-index" else "docs/internal",
                "detail": "Required local infrastructure condition failed: " + code + ".",
            }
        ]
        native_lines = traced_lines(trace)
        assert any(
            line.startswith(str(renderer_pid) + " ")
            and "execve(" in line
            and '"mkdocs", "build"' in line
            for line in native_lines
        )
        assert any(
            line.startswith(str(renderer_pid) + " ") and "+++ exited with 0 +++" in line
            for line in native_lines
        )
    finally:
        stop(process)
    assert snapshots(root) == before
    assert not any(path.name.startswith("docs-") for path in cache.iterdir())


def test_real_cache_link_after_configuration_read_is_refused(
    root: Path, tmp_path: Path, actual_strace: Path
) -> None:
    """Replace the actual cache while the check is stopped behind its close of the config."""
    cache = root / ".tool-cache"
    configuration = root / "mkdocs.yml"
    held = root.parent / "actual-retained-documentation-cache"
    assert not held.exists()
    before = snapshots(root)
    trace = tmp_path / "actual-late-documentation-cache.native-trace"
    process = subprocess.Popen(
        [
            str(actual_strace),
            "-f",
            "--kill-on-exit",
            "-yy",
            "-s",
            "4096",
            "-o",
            str(trace),
            "-P",
            str(configuration),
            "-e",
            "trace=close",
            "-e",
            "inject=close:signal=SIGSTOP:when=1",
            *source_python(
                str(SOURCE / "tools/check_documentation.py"), "--root", str(root), "--json"
            ),
        ],
        cwd=SOURCE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    tracee: int | None = None
    try:
        tracee = await_stop(process, trace, "The read of the configuration was not observed.")
        cache.rename(held)
        cache.symlink_to(held, target_is_directory=True)
        os.kill(tracee, signal.SIGCONT)
        stdout, stderr = process.communicate(timeout=CHILD_SECONDS)
        value = payload(
            subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr), 2
        )
        assert value["reasons"] == [
            {
                "code": "repository_inventory.symlink-entry",
                "location": ".tool-cache",
                "detail": "Required local infrastructure condition failed: "
                "repository_inventory.symlink-entry.",
            }
        ]
        closes = [line for line in traced_lines(trace) if "close(" in line]
        assert closes[0].startswith(str(tracee) + " ") and closes[0].endswith("= 0")
        assert str(configuration) in closes[0]
    finally:
        stop(process, group=True, resume=tracee)
        restore(held, cache, replace=True)
    assert snapshots(root) == before
    assert cache.is_dir() and not cache.is_symlink() and not held.exists()


_PRIVATE_LOCATIONS = (
    b".coordination/",
    b"/media/anulum",
    b"/home/anulum",
    b"aaa_God_of_the_Math_Collection",
)
_PRIVATE_LOCATION_REFUSALS = frozenset(
    {".gitignore", "tests/test_documentation.py", "tools/local_scaffold/documentation.py"}
)


def test_no_tracked_file_names_a_private_location() -> None:
    """Keep every tracked file, fixtures included, free of private workstation locations.

    The documentation policy refuses these locations in rendered pages. The repository is
    public, so the same refusal holds for every tracked file; only the files that state the
    refusal itself may hold the strings.
    """
    listed = subprocess.run(
        ["git", "-C", str(SOURCE), "ls-files", "-z"], capture_output=True, check=True
    ).stdout
    offenders = []
    for name in listed.decode("utf-8").split("\0"):
        if not name or name in _PRIVATE_LOCATION_REFUSALS:
            continue
        content = (SOURCE / name).read_bytes()
        if any(location in content for location in _PRIVATE_LOCATIONS):
            offenders.append(name)
    assert offenders == []


@pytest.mark.parametrize(("year", "accepted"), [(2027, True), (2028, False)])
def test_a_page_carries_an_end_year_that_has_begun(root: Path, year: int, accepted: bool) -> None:
    """Check a page of the new year through the whole documentation check at its first instant."""
    page = root / "docs/index.md"
    text, count = re.subn(r"((?:1996|2020)–)20\d\d\b", rf"\g<1>{year}", page.read_text())
    assert count == 2
    page.write_text(text)
    report = Report("documentation")
    verify(root, report, now=datetime(2027, 1, 1, tzinfo=UTC))
    found = [(reason["code"], reason["location"]) for reason in report.reasons]
    assert found == ([] if accepted else [("documentation.visible-provenance", "docs/index.md")])
