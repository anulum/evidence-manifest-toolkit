# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — full native own-key equation through actual public operations

"""Exercise real signature domains and whole declared receiver graphs through public verification."""

from collections import Counter
from importlib import import_module
from pathlib import Path
from typing import Final

import pytest
from tests.domain.native_possession_inputs import POSSESSION_CASES
from tests.domain.test_clock_subject_sources import assert_whole_clock_source_workflow

POSSESSION_PARTS: Final = 4
"""Modules that share the conditions, each taking every fourth one from its offset.

One module of all conditions came within two minutes of a hosted test shard's time
limit; the modules run the same assertion over disjoint conditions that together are
all of them.
"""


@pytest.mark.parametrize("condition", POSSESSION_CASES[0::POSSESSION_PARTS])
def test_actual_native_possession_equation_and_receiver_sources(
    condition: str, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """Preserve actual whole-source and raw-key equation outcomes without class admission.

    Parameters
    ----------
    condition : str
        Whole matching unqualified source, real signature-domain or receiver contradiction.
    tmp_path : Path
        Owned complete actual file-source population before first sample/context freeze.
    capfd : pytest.CaptureFixture
        Native module CLI output, without substituted production helpers or providers.
    """
    assert_whole_clock_source_workflow(condition, tmp_path, capfd)


def test_the_parts_run_every_possession_condition_exactly_once() -> None:
    """Find every part on disk and require their conditions to be the whole set, none twice."""
    parts = sorted(Path(__file__).parent.glob("test_native_possession_sources*.py"))
    assert len(parts) == POSSESSION_PARTS
    selected: Counter[str] = Counter()
    for path in parts:
        module = import_module("tests.domain." + path.stem)
        test = module.test_actual_native_possession_equation_and_receiver_sources
        (mark,) = test.pytestmark
        assert mark.name == "parametrize" and mark.args[0] == "condition"
        selected.update(mark.args[1])
    assert selected == Counter(POSSESSION_CASES)
    assert set(selected.values()) == {1}
