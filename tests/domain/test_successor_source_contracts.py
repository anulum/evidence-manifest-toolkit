# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — contracts of the V2 caller, clock and entry sources

"""Refuse malformed V2 callers and entry sources, and retain clock sources that are missing.

Each case calls the documented operation with the original fixture's references. A source
that nothing supplies stays named as missing, and no later source is invented for it.
"""

import hashlib
from dataclasses import replace
from importlib.resources import files
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast

import pytest
from tests.domain.test_qpu_registry_sources import _construction_sources
from tests.domain.test_successor_provider_boundary import _stored
from tests.domain.test_successor_trust import _callers, _sources
from tests.domain.test_verification_report_sources import _FileResolver

from evidence_manifest_toolkit import (
    BlobRef,
    ConfigurationError,
    InputRefused,
    Limits,
    StorageError,
)
from evidence_manifest_toolkit._budget import ReferenceBudget
from evidence_manifest_toolkit._clock_sources import ClockSources, acquire_clock_sources
from evidence_manifest_toolkit._entry_binding import bind_native_entry
from evidence_manifest_toolkit._entry_observation import (
    NativeEntryObservation,
    capture_verifier_entry,
)
from evidence_manifest_toolkit._file_io import read_file
from evidence_manifest_toolkit._format_sources import acquire_fixed_source, close_fixed_sources
from evidence_manifest_toolkit._invocation_wire import successor_trust_value
from evidence_manifest_toolkit._policy_source import PolicyDeclaration
from evidence_manifest_toolkit._qpu_registry import validate_qpu_registry
from evidence_manifest_toolkit._successor_configuration import decode_successor_trust

_LIMITS = Limits(4194304, 4194304, 67108864, 2048, 32, 96)
_WITNESS = "autonomous-evaluation-clock-witness-source-r4"
_JSON_FIELDS = {"entry_observation_method_ref", "implementation_environment_ref"}
_CLOCK = "/required_evaluation_time_qualification/clock_qualification_ref"


def _caller_value() -> dict[str, Any]:
    """Return the wire value of the original software caller."""
    binding, references, _ = _sources()
    return cast(dict[str, Any], successor_trust_value(_callers(binding, references, "current")[1]))


@pytest.mark.parametrize(
    ("change", "pointer"),
    (
        ("digest", "/trust/software_authorization_ref/digest"),
        ("media", "/trust/software_authorization_ref"),
        ("calendar", "/trust/evaluation_time"),
    ),
    ids=("digest-with-a-line-feed", "media-type-not-unicode", "leap-second-that-never-occurred"),
)
def test_an_invalid_reference_or_instant_is_a_configuration_error(
    change: str, pointer: str
) -> None:
    """A digest with a line feed, a media type that is no Unicode and an impossible instant.

    Parameters
    ----------
    change : str
        The changed fact.
    pointer : str
        Expected position.
    """
    value = _caller_value()
    decode_successor_trust(value)
    if change == "digest":
        value["software_authorization_ref"]["digest"] += "\n"
    elif change == "media":
        value["software_authorization_ref"]["media_type"] = "\ud800"
    else:
        value["evaluation_time"] = "2026-10-03T23:59:60Z"
    with pytest.raises(ConfigurationError) as caught:
        decode_successor_trust(value)
    assert (caught.value.reason.code, caught.value.reason.pointer) == (
        "configuration_error",
        pointer,
    )


def _clock(witness: BlobRef, population: dict[str, Path]) -> ClockSources:
    """Acquire the clock sources that a policy and an unsigned caller select.

    Parameters
    ----------
    witness : BlobRef
        The policy's clock qualification.
    population : dict
        Files the resolver supplies.

    Returns
    -------
    ClockSources
        The acquired sources.
    """
    binding, references, _ = _sources()
    return acquire_clock_sources(
        trust=_callers(binding, references, "current")[0],
        policy_reference=references[0],
        declaration=PolicyDeclaration(
            "operational",
            (),
            ("evidence",),
            "principal",
            "role",
            "segment",
            True,
            witness,
            MappingProxyType({}),
        ),
        formats={},
        resolver=_FileResolver(population),
        budget=ReferenceBudget(_LIMITS),
        class_sources=(),
    )


def witness_value(reference: dict[str, str]) -> dict[str, object]:
    """Return a grammatical clock witness in which every reference is the given one.

    Parameters
    ----------
    reference : dict
        Wire value of the reference.

    Returns
    -------
    dict
        The witness's wire value.
    """
    sample = {
        "utc_lexeme": "2026-10-03T12:00:00Z",
        "utc_epoch_ns": "1790942400000000000",
        "monotonic_ticks": "1",
        "clock_sample_raw_ref": reference,
        "accuracy_radius_ns": "1",
        "mapping_error_bound_ns": "0",
        "quantization_error_bound_ns": "0",
    }
    return {
        "format_version": _WITNESS,
        "subject_ref": reference,
        "request_id": "request",
        "caller_utc_lexeme": "2026-10-03T12:00:00Z",
        "profile_ref": reference,
        "acceptance_body_ref": reference,
        "acceptance_statement_ref": None,
        "ordered_acceptance_receipt_refs": [],
        "controller_identity_ref": reference,
        "observer_identity_ref": reference,
        "raw_synchronization_refs": [reference],
        "monotonic_domain_ref": reference,
        "ticks_per_second": {"numerator": "1000000000", "denominator": "1"},
        "before": sample,
        "after": sample,
        "use_sample_raw_ref": reference,
        "use_monotonic_ticks": "1",
        "event_utc_lower_ns": "0",
        "event_utc_upper_ns": "1",
        "use_utc_upper_ns": "1",
        "assurance": "captured_unqualified_until_full_predicate_passes",
        "custody_class": "unsigned_declared",
        "identity_class": "declared_by_launcher_under_the_seat_account",
        "whole_conditions_and_limitations_ref": reference,
        "holdover_and_use_error_derivation_ref": reference,
        "complete_authorization_obligations_ref": reference,
        "use_error_bound_ns": "0",
        "first_sample_source_ref": reference,
        "evaluation_origin": "first_actual_before_sample_frozen_before_whole_context",
    }


def test_a_missing_witness_selects_no_subject() -> None:
    """Without the witness there is no clock subject, and the witness is named as missing."""
    _, references, _ = _sources()
    witness = references[1]
    sources = _clock(witness, {})
    assert set(sources.fixed) == {"witness", "first_sample", "profile"}
    assert not sources.configurations and not sources.documents
    assert witness in sources.closure.missing_references


def test_a_missing_subject_selects_no_configuration(tmp_path: Path) -> None:
    """A valid witness whose subject is missing names it and selects none of its sources.

    Parameters
    ----------
    tmp_path : Path
        Owned source directory.
    """
    absent = {
        "digest": "sha256:" + "b" * 64,
        "byte_length": "2",
        "media_type": "application/json",
        "digest_basis": "raw_bytes",
    }
    witness = _stored(witness_value(absent), tmp_path)
    sources = _clock(witness, {witness.digest + "|raw_bytes": tmp_path / witness.digest[7:]})
    assert set(sources.documents) == {"witness"}
    assert set(sources.fixed) == {"witness", "first_sample", "profile", "subject", "acceptance"}
    assert not sources.configurations
    assert BlobRef.from_mapping(absent) in sources.closure.missing_references


def test_a_missing_fixed_source_is_no_closure_root() -> None:
    """A selected source that nothing supplies is reported as missing and traversed nowhere."""
    _, references, _ = _sources()
    budget = ReferenceBudget(_LIMITS)
    resolver = _FileResolver({})
    source = acquire_fixed_source(
        references[0],
        format_name=_WITNESS,
        formats={},
        resolver=resolver,
        budget=budget,
        subject=references[1].digest,
        pointer="/clock",
    )
    assert source.source.document is None
    result = close_fixed_sources((source,), formats={}, resolver=resolver, budget=budget)
    assert result.missing_references == (references[0],)
    assert [call for call, _ in resolver.calls] == [references[0]]


def test_the_complete_cohort_is_read_once_per_operation() -> None:
    """A second check under the same budget charges nothing and reaches the same result."""
    registry, limits, _ = _construction_sources()
    budget = ReferenceBudget(limits)
    validate_qpu_registry(registry, budget=budget)
    total = budget.total_bytes
    assert total > 0
    validate_qpu_registry(registry, budget=budget)
    assert budget.total_bytes == total


def _bind(
    entry: object,
    population: dict[str, bytes],
    directory: Path,
    *,
    limits: Limits = _LIMITS,
) -> None:
    """Bind an entry with the installed method and the given raw sources.

    Parameters
    ----------
    entry : object
        The entry observation.
    population : dict
        Raw bytes by binding field, declared by their own reference. A field whose name ends
        in ``!`` is declared the same way, but its stored bytes are others.
    directory : Path
        Owned source directory.
    limits : Limits
        Operation limits.
    """
    binding, references, _ = _sources()
    raw = {
        "entry_observation_method_ref": files("evidence_manifest_toolkit")
        .joinpath("_native_entry_method.json")
        .read_bytes(),
        **{name.removesuffix("!"): data for name, data in population.items()},
    }
    stored: dict[str, Path] = {}
    for name, data in raw.items():
        digest = hashlib.sha256(data).hexdigest()
        path = directory / digest
        path.write_bytes(b"other" if name + "!" in population else data)
        reference = BlobRef(
            "sha256:" + digest,
            str(len(data)),
            "application/json" if name in _JSON_FIELDS else "text/plain",
            "raw_bytes",
        )
        binding[name] = dict(reference.to_mapping())
        stored[reference.digest + "|raw_bytes"] = path
    bind_native_entry(
        cast(NativeEntryObservation, entry),
        trust=_callers(binding, references, "current")[0],
        policy_reference=references[0],
        resolver=_FileResolver(stored),
        budget=ReferenceBudget(limits),
    )


def _entry() -> NativeEntryObservation:
    """Return this process's actual entry observation."""
    entry = capture_verifier_entry()
    assert isinstance(entry, NativeEntryObservation)
    return entry


def _refusal(error: ConfigurationError | InputRefused) -> tuple[str, str | None]:
    """Return a refusal's code and position."""
    return error.reason.code, error.reason.pointer


def test_an_entry_that_was_never_observed_is_refused(tmp_path: Path) -> None:
    """A value other than an entry observation, and an impossible order of ticks, are refused.

    Parameters
    ----------
    tmp_path : Path
        Owned source directory.
    """
    entry = _entry()
    for value in (None, replace(entry, acquired_through_ticks=entry.entry_ticks - 1)):
        with pytest.raises(InputRefused) as caught:
            _bind(value, {}, tmp_path)
        assert _refusal(caught.value) == ("policy_unavailable", _CLOCK)


def test_the_installed_method_obeys_the_operation_limits(tmp_path: Path) -> None:
    """The installed method resource is refused above the blob bound or the depth bound.

    Parameters
    ----------
    tmp_path : Path
        Owned source directory.
    """
    entry = _entry()
    for limits in (replace(_LIMITS, max_blob_bytes=64), replace(_LIMITS, max_json_depth=1)):
        with pytest.raises(InputRefused) as caught:
            _bind(entry, {}, tmp_path, limits=limits)
        assert caught.value.reason.code == "limit_exceeded"


def test_other_bytes_than_the_declared_entry_source_are_refused(tmp_path: Path) -> None:
    """A resolver that supplies other bytes for the declared boot identity is refused.

    Parameters
    ----------
    tmp_path : Path
        Owned source directory.
    """
    entry = _entry()
    with pytest.raises(InputRefused) as caught:
        _bind(entry, {"boot_domain_ref!": entry.boot_bytes}, tmp_path)
    assert _refusal(caught.value) == (
        "reference_mismatch",
        "/trust/clock_entry_binding/boot_domain_ref",
    )


def test_a_process_source_without_a_start_time_is_refused(tmp_path: Path) -> None:
    """A process source that is no complete kernel record identifies no process.

    Parameters
    ----------
    tmp_path : Path
        Owned source directory.
    """
    entry = _entry()
    with pytest.raises(InputRefused) as caught:
        _bind(
            entry,
            {
                "boot_domain_ref": entry.boot_bytes,
                "process_start_identity_ref": b"1 (python) S 0",
                "implementation_environment_ref": entry.environment_json,
            },
            tmp_path,
        )
    assert _refusal(caught.value) == ("policy_unavailable", _CLOCK)


def test_a_file_that_yields_more_than_its_size_is_refused() -> None:
    """A kernel file reports size 0 and yields more bytes than the caller admits."""
    path = Path("/proc/self/status")
    assert path.stat().st_size == 0
    with pytest.raises(InputRefused) as caught:
        read_file(path, max_bytes=1)
    assert caught.value.reason.code == "limit_exceeded"
    with pytest.raises(StorageError):
        read_file(path.parent, max_bytes=1)
