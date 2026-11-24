# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — caller trust and policy arguments of the public operations

"""Refuse every malformed caller trust or policy argument before any source is evaluated.

Each case changes exactly one field of the original current verification fixture's
trust selection or policy and calls the public ``verify`` (or ``seal`` for signed
construction), which must refuse it as a configuration error at the field's pointer.
"""

import dataclasses
import json
from pathlib import Path
from typing import Any, cast

import pytest
from tests.domain.test_signed_sealing_sources import (
    _MANIFEST,
    _RFC8032_TEST_2,
    _fields,
    _Fixture,
    _PublishedKey,
)
from tests.domain.test_signed_sealing_sources import fixture as fixture
from tests.domain.test_verification_report_sources import _FileResolver, _object, _text

from evidence_manifest_toolkit import (
    BlobRef,
    ConfigurationError,
    ReferenceRequirement,
    SigningRequest,
    VerificationPolicy,
    seal,
    verify,
)

_SOURCE = (
    Path(__file__).parent / "fixtures/evidence-command-sources/verify-current-whole-fixture.json"
)
_LONE_SURROGATE = "\ud800"
_PATH = "author-ref-0"


def _policy() -> VerificationPolicy:
    """Return the original fixture's verification policy.

    Returns
    -------
    VerificationPolicy
        Its policy reference, required claims and required purposes.
    """
    declaration = _object(_object(json.loads(_SOURCE.read_bytes()))["complete_library_inputs"])
    policy = _object(declaration["policy"])
    return VerificationPolicy(
        BlobRef.from_mapping(_object(policy["policy_ref"])),
        tuple(_text(value) for value in cast(list[object], policy["required_claim_ids"])),
        ("evidence",),
    )


def _verify(fixture: _Fixture, *, trust: object, policy: object) -> None:
    """Call the public verification with one possibly malformed caller argument.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    trust : object
        Caller trust selection.
    policy : object
        Caller verification policy.
    """
    verify(
        fixture.content,
        schema_id=_MANIFEST,
        envelopes=(fixture.evidence,),
        registry=fixture.registry,
        resolver=_FileResolver(fixture.population),
        limits=fixture.limits,
        policy=cast(Any, policy),
        trust=cast(Any, trust),
    )


def _requirement(subject: str, **changes: Any) -> ReferenceRequirement:
    """Return a well-formed manifest reference requirement with field changes.

    Parameters
    ----------
    subject : str
        Required subject digest.
    **changes : Any
        Fields to replace, possibly with malformed values.

    Returns
    -------
    ReferenceRequirement
        The requirement.
    """
    return dataclasses.replace(
        ReferenceRequirement(subject, _MANIFEST, _PATH, ("/payload_ref",)), **changes
    )


@pytest.mark.parametrize(
    ("case", "pointer"),
    (
        ("not-a-trust-context", "/trust"),
        ("bootstrap-not-a-reference", "/trust/bootstrap_policy_ref"),
        ("bootstrap-digest-malformed", "/trust/bootstrap_policy_ref"),
        ("snapshot-media-type-empty", "/trust/current_snapshot_ref"),
        ("snapshot-media-type-not-unicode", "/trust/current_snapshot_ref"),
        ("snapshot-schema-empty", "/trust/current_snapshot_ref"),
        ("floor-leading-zero", "/trust/accepted_sequence_floor"),
        ("floor-not-text", "/trust/accepted_sequence_floor"),
        ("floor-too-long", "/trust/accepted_sequence_floor"),
        ("mode-unknown", "/trust/evaluation_mode"),
        ("time-not-text", "/trust/evaluation_time"),
        ("time-impossible", "/trust/evaluation_time"),
        ("envelopes-not-a-tuple", "/trust/control_envelopes"),
        ("envelope-not-bytes", "/trust/control_envelopes/1"),
        ("archive-not-a-reference", "/trust/archived_snapshot_ref"),
        ("historical-without-archive", "/trust/archived_snapshot_ref"),
    ),
)
def test_malformed_trust_selection_is_a_configuration_error(
    fixture: _Fixture, case: str, pointer: str
) -> None:
    """Each malformed trust field is refused at its pointer before any source is read.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The changed trust field.
    pointer : str
        Expected configuration pointer.
    """
    trust = fixture.trust
    snapshot = trust.current_snapshot_ref
    changed: object
    if case == "not-a-trust-context":
        changed = object()
    elif case == "bootstrap-not-a-reference":
        changed = dataclasses.replace(
            trust, bootstrap_policy_ref=cast(Any, trust.bootstrap_policy_ref.to_mapping())
        )
    elif case == "bootstrap-digest-malformed":
        changed = dataclasses.replace(
            trust,
            bootstrap_policy_ref=dataclasses.replace(
                trust.bootstrap_policy_ref, digest="sha256:not-hex"
            ),
        )
    elif case == "snapshot-media-type-empty":
        changed = dataclasses.replace(
            trust, current_snapshot_ref=dataclasses.replace(snapshot, media_type="")
        )
    elif case == "snapshot-media-type-not-unicode":
        changed = dataclasses.replace(
            trust, current_snapshot_ref=dataclasses.replace(snapshot, media_type=_LONE_SURROGATE)
        )
    elif case == "snapshot-schema-empty":
        changed = dataclasses.replace(
            trust, current_snapshot_ref=dataclasses.replace(snapshot, schema_id="")
        )
    elif case.startswith("floor-"):
        floor: object = {
            "floor-leading-zero": "01",
            "floor-not-text": 1,
            "floor-too-long": "9" * 257,
        }[case]
        changed = dataclasses.replace(trust, accepted_sequence_floor=cast(Any, floor))
    elif case == "mode-unknown":
        changed = dataclasses.replace(trust, evaluation_mode=cast(Any, "future"))
    elif case.startswith("time-"):
        time: object = 0 if case == "time-not-text" else "2026-13-01T00:00:00Z"
        changed = dataclasses.replace(trust, evaluation_time=cast(Any, time))
    elif case == "envelopes-not-a-tuple":
        changed = dataclasses.replace(
            trust, control_envelopes=cast(Any, list(trust.control_envelopes))
        )
    elif case == "envelope-not-bytes":
        first, second = trust.control_envelopes
        changed = dataclasses.replace(
            trust, control_envelopes=cast(Any, (first, second.decode("ascii")))
        )
    elif case == "archive-not-a-reference":
        changed = dataclasses.replace(trust, archived_snapshot_ref=cast(Any, snapshot.to_mapping()))
    else:
        changed = dataclasses.replace(trust, evaluation_mode="historical")
    with pytest.raises(ConfigurationError) as refused:
        _verify(fixture, trust=changed, policy=_policy())
    assert refused.value.reason.pointer == pointer


def test_signed_construction_requires_the_current_mode(fixture: _Fixture) -> None:
    """A historical trust selection, valid for verification, is refused for signing.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    """
    trust = dataclasses.replace(
        fixture.trust,
        evaluation_mode="historical",
        archived_snapshot_ref=fixture.trust.current_snapshot_ref,
    )
    signer = _PublishedKey(_RFC8032_TEST_2)
    with pytest.raises(ConfigurationError) as refused:
        seal(
            fixture.content,
            schema_id=_MANIFEST,
            registry=fixture.registry,
            resolver=_FileResolver(fixture.population),
            limits=fixture.limits,
            signing=SigningRequest(_fields(fixture.evidence)),
            signer=signer,
            trust=trust,
        )
    assert refused.value.reason.pointer == "/trust/evaluation_mode"
    assert signer.calls == 0


@pytest.mark.parametrize(
    ("case", "pointer"),
    (
        ("not-a-policy", "/policy"),
        ("policy-reference-malformed", "/policy/policy_ref"),
        ("claims-not-a-tuple", "/policy/required_claim_ids"),
        ("claim-empty", "/policy/required_claim_ids"),
        ("claims-repeated", "/policy/required_claim_ids"),
        ("purposes-repeated", "/policy/required_purposes"),
        ("purpose-unknown", "/policy/required_purposes"),
        ("paths-not-a-tuple", "/policy/required_reference_paths"),
        ("path-not-a-requirement", "/policy/required_reference_paths/0"),
        ("path-subject-malformed", "/policy/required_reference_paths/0/subject_digest"),
        ("path-reserved-label", "/policy/required_reference_paths/0/path_id"),
        ("path-schema-unknown", "/policy/required_reference_paths/0/schema_id"),
        ("path-repeated", "/policy/required_reference_paths/1"),
        ("path-unknown", "/policy/required_reference_paths/0/path_id"),
        ("instances-not-a-tuple", "/policy/required_reference_paths/0/instances"),
        ("instance-not-text", "/policy/required_reference_paths/0/instances"),
        ("instances-repeated", "/policy/required_reference_paths/0/instances"),
        ("instance-outside-the-path", "/policy/required_reference_paths/0/instances"),
    ),
)
def test_malformed_verification_policy_is_a_configuration_error(
    fixture: _Fixture, case: str, pointer: str
) -> None:
    """Each malformed policy field is refused at its pointer before policy bytes are read.

    Parameters
    ----------
    fixture : _Fixture
        Original library inputs.
    case : str
        The changed policy field.
    pointer : str
        Expected configuration pointer.
    """
    policy = _policy()
    subject = fixture.trust.current_snapshot_ref.digest
    changed: object
    if case == "not-a-policy":
        changed = object()
    elif case == "policy-reference-malformed":
        changed = dataclasses.replace(policy, policy_ref=cast(Any, policy.policy_ref.to_mapping()))
    elif case == "claims-not-a-tuple":
        changed = dataclasses.replace(
            policy, required_claim_ids=cast(Any, list(policy.required_claim_ids))
        )
    elif case == "claim-empty":
        changed = dataclasses.replace(policy, required_claim_ids=(*policy.required_claim_ids, ""))
    elif case == "claims-repeated":
        claim = policy.required_claim_ids[0]
        changed = dataclasses.replace(policy, required_claim_ids=(claim, claim))
    elif case == "purposes-repeated":
        changed = dataclasses.replace(policy, required_purposes=("evidence", "evidence"))
    elif case == "purpose-unknown":
        changed = dataclasses.replace(policy, required_purposes=cast(Any, ("unknown_purpose",)))
    elif case == "paths-not-a-tuple":
        changed = dataclasses.replace(
            policy, required_reference_paths=cast(Any, [_requirement(subject)])
        )
    else:
        requirements: tuple[object, ...] = {
            "path-not-a-requirement": ("not-a-requirement",),
            "path-subject-malformed": (_requirement("sha256:not-hex"),),
            "path-reserved-label": (_requirement(subject, path_id="typed-control:certificate"),),
            "path-schema-unknown": (_requirement(subject, schema_id="unknown.schema.v1"),),
            "path-repeated": (_requirement(subject), _requirement(subject)),
            "path-unknown": (_requirement(subject, path_id="author-ref-unknown"),),
            "instances-not-a-tuple": (_requirement(subject, instances=["/payload_ref"]),),
            "instance-not-text": (_requirement(subject, instances=(0,)),),
            "instances-repeated": (
                _requirement(subject, instances=("/payload_ref", "/payload_ref")),
            ),
            "instance-outside-the-path": (_requirement(subject, instances=("/other_ref",)),),
        }[case]
        changed = dataclasses.replace(policy, required_reference_paths=cast(Any, requirements))
    with pytest.raises(ConfigurationError) as refused:
        _verify(fixture, trust=fixture.trust, policy=changed)
    assert refused.value.reason.pointer == pointer
