# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — native seven-line ownership header

"""Validate fixed owner lines and the required project-specific file description."""

from typing import Literal

from .identity import REPOSITORY, header_lines


def native_header_year(
    text: str, years: range, *, style: Literal["comment", "bare", "invisible"]
) -> int | None:
    """Find the end year of a complete ownership foundation with a nonempty seventh description.

    Parameters
    ----------
    text : str
        Entire unchanged decoded source, notice or Markdown/HTML document.
    years : range
        Accepted end years of the concepts and code lines, which carry the same one.
    style : {"comment", "bare", "invisible"}
        Existing native hash comment, bare sidecar or invisible document header syntax.

    Returns
    -------
    int or None
        The year when all six owner/license/contact lines match exactly and the seventh names
        this project with a nonempty description; invisible syntax also closes correctly.
        None for every other text.
    """
    lines = text.splitlines()
    if style == "invisible":
        if len(lines) < 9 or lines[0] != "<!--" or lines[8] != "-->":
            return None
        lines = lines[1:8]
    if len(lines) < 7:
        return None
    prefix = "# " if style == "comment" else ""
    description = lines[6].removeprefix(prefix + REPOSITORY + " — ")
    if not lines[6].startswith(prefix + REPOSITORY + " — ") or not description.strip():
        return None
    return next(
        (year for year in years if lines[:6] == [prefix + line for line in header_lines(year)[:6]]),
        None,
    )
