# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — a self-bound request's records written into the caller's object store

"""Write a self-bound request's new records into the caller's object store, never replacing a file.

The launch holds its records by digest. Before verification it asks which of them the store
lacks, and after verification it publishes those, each whole and under its own digest. Other
writers may use the same store in between: a record that one of them stored with equal bytes is
present, and anything else under a record's digest refuses.
"""

import os
import secrets
import stat
from collections.abc import Mapping
from pathlib import Path

from ._errors import InputRefused, ReferenceUnavailable, StorageError
from ._offline_store import OfflineStore
from ._values import Reason


def _storage_refusal(pointer: str, detail: str) -> StorageError:
    """Return a refusal of the caller's object store.

    Parameters
    ----------
    pointer : str
        The store's position.
    detail : str
        What failed.

    Returns
    -------
    StorageError
        The refusal.
    """
    return StorageError(Reason("storage_error", None, None, pointer, detail))


def absent_objects(store: OfflineStore, staged: Mapping[str, bytes]) -> dict[str, bytes]:
    """Return the staged records the store does not hold yet, refusing any conflicting one.

    Parameters
    ----------
    store : OfflineStore
        The caller's open store.
    staged : Mapping of str to bytes
        The staged records by digest.

    Returns
    -------
    dict of str to bytes
        The records still to be written.

    Raises
    ------
    StorageError
        The store holds different bytes under a staged digest, or cannot be read.
    """
    absent: dict[str, bytes] = {}
    for name, data in staged.items():
        try:
            held = store.resolve_digest("sha256:" + name, max_bytes=len(data) + 1)
        except ReferenceUnavailable:
            absent[name] = data
            continue
        except InputRefused:
            held = None
        if held != data:
            raise _storage_refusal(
                "/objects/" + name,
                "The object store holds different bytes under a staged record's digest.",
            )
    return absent


def _held_bytes(directory: int, name: str, size: int) -> bytes | None:
    """Read at most ``size + 1`` bytes of an existing store file, never following a link.

    Parameters
    ----------
    directory : int
        The store directory's open descriptor.
    name : str
        The file's digest name.
    size : int
        The length of the record it should hold.

    Returns
    -------
    bytes or None
        The file's bytes, one longer than ``size`` when the file is longer; ``None`` when the
        name is not a regular file. The open never blocks, so a pipe under the name is refused.

    Raises
    ------
    OSError
        The name cannot be opened without following a link, or read.
    """
    descriptor = os.open(
        name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory
    )
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return None
        held = b""
        while len(held) <= size:
            chunk = os.read(descriptor, size + 1 - len(held))
            if not chunk:
                break
            held += chunk
        return held
    finally:
        os.close(descriptor)


def publish_objects(objects: Path, records: Mapping[str, bytes]) -> None:
    """Publish each record into the store under its digest, never replacing a file.

    Each record is written whole to a private name, synchronised, and linked to its digest
    name, which fails if that name exists; the private name is then removed. When another
    writer created the digest name after :func:`absent_objects` read the store, the record
    counts as present if that file holds exactly its bytes, and is refused otherwise.

    Parameters
    ----------
    objects : Path
        The caller's store directory.
    records : Mapping of str to bytes
        The records to write, by digest.

    Raises
    ------
    StorageError
        A write or link fails, or another writer put different bytes under a record's digest.
        Records linked before that one stay in the store under their own digests.
    """
    try:
        directory = os.open(objects, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for name, data in records.items():
                private = ".emt-object-" + secrets.token_hex(8)
                descriptor = os.open(
                    private,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o644,
                    dir_fd=directory,
                )
                try:
                    try:
                        view = memoryview(data)
                        while view:
                            view = view[os.write(descriptor, view) :]
                        os.fsync(descriptor)
                    finally:
                        os.close(descriptor)
                    try:
                        os.link(private, name, src_dir_fd=directory, dst_dir_fd=directory)
                    except FileExistsError:
                        if _held_bytes(directory, name, len(data)) != data:
                            raise _storage_refusal(
                                "/objects/" + name,
                                "Another writer stored different bytes under a record's digest.",
                            ) from None
                finally:
                    os.unlink(private, dir_fd=directory)
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError:
        raise _storage_refusal("/objects", "The object store could not be written.") from None
