# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — records written into a store that another writer uses too

"""Publish records into a store in which another writer already put a file under their digest.

The launch asks which records the store lacks, and publishes them later. A file that another
writer stored in between is what these tests put there: the publication finds it under the
record's digest and never replaces it.
"""

import hashlib
import os
from collections.abc import Callable
from pathlib import Path

import pytest

from evidence_manifest_toolkit import StorageError
from evidence_manifest_toolkit._object_publication import publish_objects
from evidence_manifest_toolkit.offline import OfflineStore

_RECORDS = {hashlib.sha256(data).hexdigest(): data for data in (b"first", b"second", b"third")}
_FIRST, _SECOND, _THIRD = _RECORDS


def _publish(objects: Path) -> None:
    """Publish the records into a store that is opened for them alone."""
    with OfflineStore(objects) as store:
        publish_objects(store, _RECORDS)


def _listing(objects: Path) -> dict[str, bytes]:
    """Return the regular files of a store by name."""
    return {path.name: path.read_bytes() for path in objects.iterdir() if path.is_file()}


def test_each_record_is_stored_whole_under_its_digest(tmp_path: Path) -> None:
    """Every record is one file of its own, and no private name remains."""
    _publish(tmp_path)
    assert _listing(tmp_path) == _RECORDS
    assert [(tmp_path / name).stat().st_nlink for name in _RECORDS] == [1, 1, 1]


def test_equal_bytes_of_another_writer_are_the_record_itself(tmp_path: Path) -> None:
    """The other writer's file stays, and the records after it are stored."""
    (tmp_path / _SECOND).write_bytes(_RECORDS[_SECOND])
    identity = (tmp_path / _SECOND).stat().st_ino
    _publish(tmp_path)
    assert _listing(tmp_path) == _RECORDS
    assert (tmp_path / _SECOND).stat().st_ino == identity


@pytest.mark.parametrize("held", [b"", b"sec", b"another", b"second "])
def test_other_bytes_under_a_record_digest_refuse_and_stay(tmp_path: Path, held: bytes) -> None:
    """A shorter, different or longer file refuses; the record stored before it remains."""
    (tmp_path / _SECOND).write_bytes(held)
    with pytest.raises(StorageError) as caught:
        _publish(tmp_path)
    assert (caught.value.reason.pointer, caught.value.reason.detail) == (
        "/objects/" + _SECOND,
        "Another writer stored different bytes under a record's digest.",
    )
    assert _listing(tmp_path) == {_FIRST: _RECORDS[_FIRST], _SECOND: held}


@pytest.mark.parametrize("make", [os.mkfifo, os.mkdir])
def test_an_entry_that_is_no_file_refuses_without_waiting(
    tmp_path: Path, make: Callable[[Path], None]
) -> None:
    """A pipe without a writer or a directory under a record's digest is not the record."""
    make(tmp_path / _FIRST)
    with pytest.raises(StorageError) as caught:
        _publish(tmp_path)
    assert caught.value.reason.pointer == "/objects/" + _FIRST
    assert _listing(tmp_path) == {}


def test_a_link_under_a_record_digest_is_never_followed(tmp_path: Path) -> None:
    """A link refuses even when it leads to the record's own bytes."""
    objects = tmp_path / "objects"
    objects.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(_RECORDS[_FIRST])
    (objects / _FIRST).symlink_to(elsewhere)
    with pytest.raises(StorageError) as caught:
        _publish(objects)
    assert (caught.value.reason.pointer, caught.value.reason.detail) == (
        "/objects",
        "The object store could not be written.",
    )
    assert [path.name for path in objects.iterdir()] == [_FIRST]
    assert (objects / _FIRST).is_symlink()


@pytest.mark.parametrize("replacement", ["directory", "link"])
def test_the_records_go_where_the_open_store_reads(tmp_path: Path, replacement: str) -> None:
    """Another directory under the store's path after its opening receives nothing."""
    objects, moved, other = tmp_path / "objects", tmp_path / "moved", tmp_path / "other"
    objects.mkdir()
    other.mkdir()
    with OfflineStore(objects) as store:
        objects.rename(moved)
        if replacement == "directory":
            other.rename(objects)
        else:
            objects.symlink_to(other)
        publish_objects(store, _RECORDS)
        assert all(
            store.resolve_digest("sha256:" + name, max_bytes=16) == data
            for name, data in _RECORDS.items()
        )
    assert _listing(moved) == _RECORDS
    assert _listing(objects) == {}


def test_a_closed_store_takes_no_record(tmp_path: Path) -> None:
    """A closed store has no directory any more, and its former path is not opened again."""
    with OfflineStore(tmp_path) as store:
        pass
    with pytest.raises(StorageError) as caught:
        publish_objects(store, _RECORDS)
    assert caught.value.reason.code == "storage_error"
    assert _listing(tmp_path) == {}
