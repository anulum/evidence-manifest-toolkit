# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# EVIDENCE-MANIFEST-TOOLKIT — a report name held from the first capture until the report replaces it

"""Hold a self-bound report's fresh name until the finished report replaces it.

The self-bound command publishes, in turn, the request's store records, the request directory
and the report. The launch publishes the first two, and the report can only follow them. So
that no other writer can take the report's name in between, the command creates that name
before anything is captured, as an empty file of its own. The finished report is staged under
a private name and exchanged with the reservation in one ``renameat2`` call, and the command
then checks that what it exchanged out was still its own reservation. Not every file system
can exchange two names, so the reservation makes the same exchange once with a second empty
file, and a host without it refuses there. A refusal anywhere removes the reservation if it is
still the command's own.
"""

import errno
import os
import uuid
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from ._directory_publication import RENAME_EXCHANGE, renameat2
from ._publication import storage_refusal
from ._reference_paths import configuration_refusal


def _exchange(directory: int, first: str, second: str) -> None:
    """Swap two names of one anchored directory atomically through Linux renameat2.

    The call is the directory publisher's own, so a host without the exchange refuses as it
    does there.

    Parameters
    ----------
    directory : int
        The parent directory's open descriptor.
    first, second : str
        The two immediate names, both of which must exist.

    Raises
    ------
    ConfigurationError
        The host has no ``renameat2`` exchange.
    OSError
        The exchange fails.
    """
    renameat2(directory, first, second, RENAME_EXCHANGE, "Native report exchange failed.")


def _identity(directory: int, name: str) -> tuple[int, int]:
    """Return an immediate entry's device and inode without following a link."""
    metadata = os.stat(name, dir_fd=directory, follow_symlinks=False)
    return metadata.st_dev, metadata.st_ino


@dataclass(frozen=True, slots=True)
class ReportReservation:
    """A report name this process created empty and still holds open.

    Attributes
    ----------
    directory : int
        The report's parent directory, open.
    name : str
        The report's immediate name.
    descriptor : int
        The reservation file, open.
    identity : tuple of int
        The reservation's device and inode.
    """

    directory: int
    name: str
    descriptor: int
    identity: tuple[int, int]


def _exchange_in(reservation: ReportReservation, data: bytes) -> ReportReservation:
    """Stage a file beside the reservation and exchange the two in one step.

    Parameters
    ----------
    reservation : ReportReservation
        The held name; the caller still closes it.
    data : bytes
        The staged file's entire content.

    Returns
    -------
    ReportReservation
        The same name, now held through the staged file, whose descriptor is open.

    Raises
    ------
    ConfigurationError
        The host or the file system has no ``renameat2`` exchange.
    StorageError
        The file cannot be staged or exchanged, or the name no longer holds ``reservation``.
        Another writer's file is put back under the name unchanged; if the system refuses
        that, it stays under the staging name. The staged file is removed only while the
        staging name still holds it.
    """
    stage = ".emt-report-" + uuid.uuid4().hex
    directory = reservation.directory
    try:
        descriptor = os.open(
            stage,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=directory,
        )
    except OSError:
        raise storage_refusal() from None
    metadata = os.fstat(descriptor)
    staged = ReportReservation(
        directory, reservation.name, descriptor, (metadata.st_dev, metadata.st_ino)
    )
    try:
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[os.write(descriptor, remaining) :]
        os.fsync(descriptor)
        _exchange(directory, stage, reservation.name)
        if _identity(directory, stage) != reservation.identity:
            _exchange(directory, stage, reservation.name)
            raise OSError(errno.ESTALE, "The report reservation was replaced.")
    except BaseException as error:
        with suppress(OSError):
            if _identity(directory, stage) == staged.identity:
                os.unlink(stage, dir_fd=directory)
        os.close(descriptor)
        if isinstance(error, OSError):
            raise storage_refusal() from None
        raise
    with suppress(OSError):
        os.unlink(stage, dir_fd=directory)
    return staged


def reserve_report(destination: Path) -> ReportReservation:
    """Create the report's name exclusively as an empty file this process holds.

    The new file is exchanged once with a second empty one, exactly as the finished report
    will be, so a host or file system without the exchange refuses here.

    Parameters
    ----------
    destination : Path
        The caller's fresh report file, within an existing directory.

    Returns
    -------
    ReportReservation
        The held name.

    Raises
    ------
    ConfigurationError
        Any file, directory or link already has the name, at ``/report``, or two names of the
        directory cannot be exchanged. Nothing is then left behind.
    StorageError
        The parent directory cannot be opened, or a file cannot be created or exchanged.
    """
    if "\0" in os.fspath(destination):
        raise storage_refusal()
    try:
        directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        raise storage_refusal() from None
    try:
        descriptor = os.open(
            destination.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=directory,
        )
    except FileExistsError:
        os.close(directory)
        raise configuration_refusal("/report") from None
    except OSError:
        os.close(directory)
        raise storage_refusal() from None
    metadata = os.fstat(descriptor)
    created = ReportReservation(
        directory, destination.name, descriptor, (metadata.st_dev, metadata.st_ino)
    )
    try:
        held = _exchange_in(created, b"")
    except BaseException:
        release_report(created)
        raise
    os.close(descriptor)
    return held


def release_report(reservation: ReportReservation) -> None:
    """Remove the reservation if it is still this process's own, then close it.

    A refusal is already on its way when this runs, so a failure to remove the reservation is
    not raised over it; the empty file then stays under the report's name.

    Parameters
    ----------
    reservation : ReportReservation
        The held name.
    """
    try:
        with suppress(OSError):
            if _identity(reservation.directory, reservation.name) == reservation.identity:
                os.unlink(reservation.name, dir_fd=reservation.directory)
    finally:
        os.close(reservation.descriptor)
        os.close(reservation.directory)


def publish_reserved_report(reservation: ReportReservation, data: bytes) -> None:
    """Replace the reservation with the whole report in one exchange, then release the name.

    Parameters
    ----------
    reservation : ReportReservation
        The held name; it is closed on return.
    data : bytes
        The entire serialised report.

    Raises
    ------
    ConfigurationError
        The host no longer has the exchange that :func:`reserve_report` made.
    StorageError
        The report cannot be staged or exchanged, or the name no longer holds this process's
        reservation. Another writer's file is put back under the name unchanged or, if the
        system refuses that, stays under the staging name. The reservation is removed only
        while the report's name still holds it. If only the
        directory cannot be synchronised after the exchange, the finished report stays.
    """
    try:
        published = _exchange_in(reservation, data)
    except BaseException:
        release_report(reservation)
        raise
    os.close(reservation.descriptor)
    os.close(published.descriptor)
    try:
        os.fsync(reservation.directory)
    except OSError:
        raise storage_refusal() from None
    finally:
        os.close(reservation.directory)
