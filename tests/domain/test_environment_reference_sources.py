# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — the manifest's environment reference diagnostics

"""Report a manifest environment reference that is absent, mismatched or of another basis.

Each case verifies, through the public ``verify``, a copy of the original manifest whose
environment reference is changed in one field. An absent environment and one of another byte
length are reported in the environment's own words, while bytes that are no JSON under the
JCS basis keep the strict parser's own reason; the manifest's structure stays valid in each.
"""

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from tests.domain.test_caller_configuration_sources import _policy
from tests.domain.test_signed_sealing_sources import _MANIFEST, _Fixture
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import verify


def _changed(fixture: _Fixture, case: str) -> tuple[bytes, dict[str, Path]]:
    """Return the manifest with its environment reference changed, and the population.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        ``absent``, ``another-length`` or ``text-under-jcs``.

    Returns
    -------
    tuple
        The manifest bytes and the resolver population.
    """
    manifest: dict[str, Any] = copy.deepcopy(json.loads(fixture.content))
    environment = manifest["environment_ref"]
    population = dict(fixture.population)
    if case == "absent":
        environment["digest"] = "sha256:" + "7" * 64
    elif case == "another-length":
        environment["byte_length"] = "1"
    else:
        path = fixture.population[environment["digest"] + "|" + environment["digest_basis"]]
        environment["digest_basis"] = "jcs_content"
        population[environment["digest"] + "|jcs_content"] = path
    data: bytes = rfc8785.dumps(manifest)
    return data, population


@pytest.mark.parametrize(
    ("case", "code", "detail"),
    (
        ("absent", "reference_unavailable", "The required environment reference is unavailable."),
        (
            "another-length",
            "reference_mismatch",
            "The required environment reference does not match.",
        ),
        ("text-under-jcs", "invalid_json", "Input is not valid strict JSON."),
    ),
)
def test_an_environment_reference_that_does_not_hold_is_reported(
    fixture: _Fixture, case: str, code: str, detail: str
) -> None:
    """An environment reference that does not hold is reported at that reference.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The change to the environment reference.
    code : str
        Expected reason code.
    detail : str
        Expected fixed detail.
    """
    data, population = _changed(fixture, case)
    report = verify(
        data,
        schema_id=_MANIFEST,
        envelopes=(),
        registry=fixture.registry,
        resolver=_FileResolver(population),
        limits=fixture.limits,
        policy=_policy(),
        trust=fixture.trust,
    )
    assert report.structure == "valid"
    at_environment = {
        (reason.code, reason.detail)
        for reason in report.reasons
        if reason.pointer == "/environment_ref"
    }
    assert at_environment == {(code, detail)}
