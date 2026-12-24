# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — native ownership public-source tests

"""Exercise native source, notice and invisible headers through the real public guard."""

import re
import shutil
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from local_scaffold.identity import accepted_years
from local_scaffold.provenance import header_check, verify
from local_scaffold.reports import Report
from tests.conftest import SOURCE, payload, run_guard, snapshots

_STYLES = (
    ("comment", "src/evidence_manifest_toolkit/_utc.py"),
    ("bare", "src/evidence_manifest_toolkit/py.typed.license"),
    ("invisible", "docs/api.md"),
)
_SIDECAR = "dependency-provenance.json.license"
_LAST_OF_2026 = datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
_FIRST_OF_2027 = datetime(2027, 1, 1, tzinfo=UTC)


@pytest.fixture
def ownership_root(tmp_path: Path) -> Path:
    """Copy a small complete original licensing cohort, without producing surrogate source.

    Parameters
    ----------
    tmp_path : Path
        Owned Samsung root for genuine whole-source inputs and native REUSE outputs.

    Returns
    -------
    Path
        Real unchanged project/runtime/third-party/fixture bytes and complete native licensing.
    """
    objects = SOURCE / "tests/domain/fixtures/evidence-command-sources/objects"
    original_object = next(path for path in sorted(objects.iterdir()) if path.suffix != ".license")
    names = [
        "REUSE.toml",
        "LICENSE",
        "LICENSES/AGPL-3.0-or-later.txt",
        "LICENSES/Apache-2.0.txt",
        "dependency-provenance.json",
        "dependency-provenance.json.license",
        "src/evidence_manifest_toolkit/_utc.py",
        "src/evidence_manifest_toolkit/py.typed",
        "src/evidence_manifest_toolkit/py.typed.license",
        "docs/api.md",
        "vendor/rfc8785/rfc8785-0.1.4+emt.1-py3-none-any.whl",
        "vendor/rfc8785/rfc8785-0.1.4+emt.1-py3-none-any.whl.license",
        "vendor/rfc8785/upstream-typing.patch",
        "vendor/rfc8785/upstream-typing.patch.license",
        "tests/fixtures/rfc8785-0.1.4-py3-none-any.whl",
        "tests/fixtures/rfc8785-0.1.4-py3-none-any.whl.license",
        "tests/domain/fixtures/diagnostic-source-vectors.json",
        "tests/domain/fixtures/diagnostic-source-vectors.json.license",
        "tests/domain/fixtures/blobref-mapping-source-vectors.json",
        "tests/domain/fixtures/blobref-mapping-source-vectors.json.license",
        "tests/domain/fixtures/cli-signer-empty-installation-source.json",
        "tests/domain/fixtures/cli-signer-empty-installation-source.json.license",
        "tests/domain/fixtures/inspection-common-source-vectors.json",
        "tests/domain/fixtures/inspection-common-source-vectors.json.license",
        "tests/domain/fixtures/json-reference-source-vectors.json",
        "tests/domain/fixtures/qpu-registry-source.json",
        "tests/domain/fixtures/qpu-registry-source.json.license",
        "tests/domain/fixtures/json-reference-source-vectors.json.license",
        str(original_object.relative_to(SOURCE)),
        str(original_object.relative_to(SOURCE)) + ".license",
    ]
    for name in names:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SOURCE / name, target)
    return tmp_path


@pytest.mark.parametrize("style, name", _STYLES, ids=[row[0] for row in _STYLES])
@pytest.mark.parametrize("change", ("foundation", "project", "empty-description"))
def test_native_full_header_refusal_and_unchanged_public_recovery(
    ownership_root: Path, style: str, name: str, change: str
) -> None:
    """Preserve valid descriptive headers and refuse every selected complete header disagreement.

    Parameters
    ----------
    ownership_root : Path
        Genuine finite original source cohort checked through the complete public command.
    style : str
        Existing native comment, notice or invisible syntax.
    name : str
        Actual original file whose complete ownership header is examined.
    change : str
        Wrong fixed foundation, wrong project or missing seventh-line description.
    """
    before = snapshots(ownership_root)
    baseline = run_guard("source_provenance", ownership_root)
    payload(baseline, 0)
    path = ownership_root / name
    original = path.read_bytes()
    text = original.decode()
    if change == "foundation":
        altered = text.replace("ORCID: 0009-0009-3560-0851", "ORCID: 0000-0000-0000-0000", 1)
    elif change == "project":
        altered = text.replace("EVIDENCE-MANIFEST-TOOLKIT —", "OTHER-PROJECT —", 1)
    else:
        assert change == "empty-description"
        lines = text.splitlines(keepends=True)
        index = 7 if style == "invisible" else 6
        prefix = "# " if style == "comment" else ""
        lines[index] = prefix + "EVIDENCE-MANIFEST-TOOLKIT — \n"
        altered = "".join(lines)
    assert altered.encode() != original
    path.write_text(altered)
    changed = snapshots(ownership_root)
    actual = payload(run_guard("source_provenance", ownership_root), 2)
    reasons = actual["reasons"]
    assert isinstance(reasons, list)
    code = (
        "source_provenance.visible-header"
        if style == "invisible"
        else "source_provenance.wrong-notice"
    )
    assert {
        "code": code,
        "location": name,
        "detail": "Required local infrastructure condition failed: " + code + ".",
    } in reasons
    assert snapshots(ownership_root) == changed
    path.write_bytes(original)
    recovered = run_guard("source_provenance", ownership_root)
    assert (recovered.returncode, recovered.stdout, recovered.stderr) == (0, baseline.stdout, b"")
    assert snapshots(ownership_root) == before


def _with_end_years(text: str, concepts: int, code: int) -> str:
    """Give the concepts and code lines and records of one text the named end years."""
    for start, year in (("1996", concepts), ("2020", code)):
        text, count = re.subn(rf"({start}[–-])20\d\d\b", rf"\g<1>{year}", text)
        assert count
    return text


@pytest.mark.parametrize("name", [row[1] for row in _STYLES], ids=[row[0] for row in _STYLES])
@pytest.mark.parametrize(
    ("now", "year", "accepted"),
    [
        (_LAST_OF_2026, 2026, True),
        (_LAST_OF_2026, 2027, False),
        (_FIRST_OF_2027, 2025, False),
        (_FIRST_OF_2027, 2026, True),
        (_FIRST_OF_2027, 2027, True),
        (_FIRST_OF_2027, 2028, False),
    ],
)
def test_end_year_runs_from_2026_to_the_current_utc_year(
    name: str, now: datetime, year: int, accepted: bool
) -> None:
    """Accept an unchanged 2026 notice and one of the running year on both sides of a new year."""
    report = Report("source_provenance")
    text = _with_end_years((SOURCE / name).read_text(encoding="utf-8"), year, year)
    header_check(name, text, report, accepted_years(now))
    assert (report.reasons == []) is accepted


@pytest.mark.parametrize("name", [row[1] for row in _STYLES], ids=[row[0] for row in _STYLES])
def test_both_lines_of_a_notice_carry_the_same_end_year(name: str) -> None:
    """Refuse a notice of which only one line was brought to the new year."""
    report = Report("source_provenance")
    text = _with_end_years((SOURCE / name).read_text(encoding="utf-8"), 2027, 2026)
    header_check(name, text, report, accepted_years(_FIRST_OF_2027))
    assert [reason["location"] for reason in report.reasons] == [name]


def test_end_years_are_counted_in_utc() -> None:
    """Leave out the new year while it has begun in one zone only."""
    early = datetime(2027, 1, 1, 0, 30, tzinfo=timezone(timedelta(hours=1)))
    assert list(accepted_years(early)) == [2026]
    assert list(accepted_years(early + timedelta(hours=1))) == [2026, 2027]


@pytest.mark.parametrize(
    ("now", "records", "codes"),
    [
        (_FIRST_OF_2027, 2027, []),
        (_FIRST_OF_2027, 2026, ["source_provenance.copyright-record"]),
        (
            _LAST_OF_2026,
            2027,
            ["source_provenance.copyright-record", "source_provenance.wrong-notice"],
        ),
    ],
    ids=["new-year", "records-behind", "year-not-begun"],
)
def test_attribution_records_carry_the_end_year_of_their_notice(
    ownership_root: Path, now: datetime, records: int, codes: list[str]
) -> None:
    """Check a JSON sidecar of 2027 through the whole source check at a given time."""
    sidecar = ownership_root / _SIDECAR
    lines = _with_end_years(sidecar.read_text(encoding="utf-8"), 2027, 2027).splitlines(True)
    lines[7:] = [line.replace("-2027 ", f"-{records} ") for line in lines[7:]]
    sidecar.write_text("".join(lines), encoding="utf-8")
    report = Report("source_provenance")
    verify(ownership_root, report, now=now)
    assert [reason["code"] for reason in report.reasons] == codes
    assert {reason["location"] for reason in report.reasons} <= {_SIDECAR}


def test_the_public_command_reads_the_clock(ownership_root: Path) -> None:
    """Accept the running year without a given time and refuse the year after it."""
    path = ownership_root / _STYLES[0][1]
    text = path.read_text(encoding="utf-8")
    year = datetime.now(UTC).year
    path.write_text(_with_end_years(text, year, year), encoding="utf-8")
    payload(run_guard("source_provenance", ownership_root), 0)
    path.write_text(_with_end_years(text, year + 1, year + 1), encoding="utf-8")
    payload(run_guard("source_provenance", ownership_root), 2)
