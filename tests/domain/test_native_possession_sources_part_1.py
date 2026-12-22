# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — native own-key possession conditions at offset 1 of four

"""Run every fourth native possession condition from offset 1 through the shared assertion."""

from pathlib import Path

import pytest
from tests.domain.native_possession_inputs import POSSESSION_CASES
from tests.domain.test_clock_subject_sources import assert_whole_clock_source_workflow
from tests.domain.test_native_possession_sources import POSSESSION_PARTS


@pytest.mark.parametrize("condition", POSSESSION_CASES[1::POSSESSION_PARTS])
def test_actual_native_possession_equation_and_receiver_sources(
    condition: str, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """Preserve actual whole-source and raw-key equation outcomes without class admission."""
    assert_whole_clock_source_workflow(condition, tmp_path, capfd)
