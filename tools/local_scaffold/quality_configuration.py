# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — complete maintained Python quality enrolment

"""Keep every required quality and text hook bound to its command and file population."""

from collections.abc import Mapping
from typing import Final, cast

from .inputs import Json
from .reports import Report

PYTHON_SOURCE_DIRECTORIES: Final = ("src", "tools", "tests")
_ENTRIES = (
    ("ruff-lint", ".venv/bin/python -m ruff check src tools tests"),
    ("ruff-format", ".venv/bin/python -m ruff format --check src tools tests"),
    ("strict-types", ".venv/bin/python -m mypy src tools tests"),
    ("native-documentation", ".venv/bin/python tools/check_documentation.py --root . --json"),
    (
        "gitleaks",
        ".tool-cache/native/gitleaks/gitleaks git --pre-commit --staged --no-banner --redact"
        " --ignore-gitleaks-allow --gitleaks-ignore-path /dev/null --config gitleaks.toml --timeout 30",
    ),
)
# Text hooks receive the files of one type; the last one receives the commit message.
_TEXT_ENTRIES = (
    ("typos", ".venv/bin/typos --config pyproject.toml --force-exclude", "text"),
    ("markdown", ".venv/bin/rumdl check --config pyproject.toml --no-cache", "markdown"),
    ("yaml", ".venv/bin/yamllint --config-file .yamllint.yaml --strict", "yaml"),
    ("toml", ".venv/bin/taplo fmt --config .taplo.toml --check", "toml"),
)
_SUBJECT_ENTRY = (
    ".venv/bin/conventional-pre-commit --strict build chore ci docs feat fix perf refactor test"
)
_SOURCE_HOOKS = [
    dict(
        id=identifier,
        name=identifier,
        language="system",
        entry=entry,
        pass_filenames=False,
        always_run=True,
    )
    for identifier, entry in _ENTRIES
]
_TEXT_HOOKS = [
    dict(id=identifier, name=identifier, language="system", entry=entry, types=[file_type])
    for identifier, entry, file_type in _TEXT_ENTRIES
]
_SUBJECT_HOOK = dict(
    id="commit-subject",
    name="commit-subject",
    language="system",
    entry=_SUBJECT_ENTRY,
    stages=["commit-msg"],
)
_CONFIGURATION = {
    "minimum_pre_commit_version": "4.7.0",
    "default_install_hook_types": ["pre-commit", "commit-msg"],
    "default_stages": ["pre-commit"],
    "default_language_version": {"python": "python3.13"},
    "repos": [{"repo": "local", "hooks": [*_SOURCE_HOOKS, *_TEXT_HOOKS, _SUBJECT_HOOK]}],
}


def check_quality_configuration(configuration: Mapping[str, Json], report: Report) -> None:
    """Require the complete closed hook declaration and strict Boolean control flags.

    Parameters
    ----------
    configuration : Mapping
        Whole bounded parsed hook file; entries are inspected as data and never executed.
    report : Report
        Retains the original hook-drift refusal when a required source or command disappears.

    Notes
    -----
    Exact command and source agreement does not claim that any quality tool ran.
    Numeric zero and one do not substitute for the two native Boolean fields.
    The exact closed configuration comparison establishes all native container
    shapes before static narrowing; the explicit Boolean type checks remain.
    """
    if configuration != _CONFIGURATION:
        report.add("dependency_alignment.hook-drift", ".pre-commit-config.yaml")
        return
    repositories = cast(list[Json], configuration["repos"])
    repository = cast(dict[str, Json], repositories[0])
    hooks = cast(list[Json], repository["hooks"])
    for item in hooks[: len(_SOURCE_HOOKS)]:
        hook = cast(dict[str, Json], item)
        if type(hook["pass_filenames"]) is not bool or type(hook["always_run"]) is not bool:
            report.add("dependency_alignment.hook-drift", ".pre-commit-config.yaml")
            return
