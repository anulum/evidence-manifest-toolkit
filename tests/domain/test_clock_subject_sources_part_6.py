# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — whole Clock subject conditions at offset 6 of eight

"""Run every eighth whole Clock subject condition from offset 6 through the shared assertion."""

from pathlib import Path

import pytest
from tests.domain.test_clock_subject_sources import (
    CLOCK_SUBJECT_CASES,
    CLOCK_SUBJECT_PARTS,
    assert_whole_clock_source_workflow,
)


@pytest.mark.parametrize("condition", CLOCK_SUBJECT_CASES[6::CLOCK_SUBJECT_PARTS])
def test_whole_clock_subject_matches_actual_invocation_and_entry_before_state(
    condition: str, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """Traverse complete source bodies and reject whole joins before unavailable V2 state."""
    assert_whole_clock_source_workflow(condition, tmp_path, capfd)
