from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256

from smw_parser.integrity import IntegrityLibrary
from simplwin_project.ide_archive import ini_section

from simpl_compiler.dataset.snapshot import (
    CVT_CONFIG_ROLE,
    INS_G6_ROLE,
    IODEV_ROLE,
    OUTS_G6_ROLE,
    PARM_G6_ROLE,
    SYMLIB2_ROLE,
    SYMLIB_ROLE,
    DatasetSnapshot,
)

from .devices import given_names
from .emit import Tables
from .files import INCLUDE_DAT, SOURCE_ENVIRONMENT, Versions, stamp
from .io_library import parse_io_library
from .library import SymbolLibrary, parse_library
from .methods import parse_methods

STAMP_WINDOW = 4096
RELEASE_PATTERN = r"^\s*RelVrs=(\S+)"
VERSION_PATTERN = r"^Version=(\S+)"
# Roles whose bytes decide a compiled program, in the order they are read.
LIBRARY_ROLES = (SYMLIB2_ROLE, SYMLIB_ROLE)
REQUIRED_ROLES = (IODEV_ROLE, INS_G6_ROLE, OUTS_G6_ROLE, PARM_G6_ROLE, CVT_CONFIG_ROLE)


class TableSetError(ValueError):
    def __init__(self, message: str, roles: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.roles = roles


@dataclass(frozen=True)
class TableSet:
    library: SymbolLibrary
    tables: Tables
    versions: Versions
    # Sanitized identity of what was read: (role, sha256, byte count).
    identities: tuple[tuple[str, str, int], ...]
    given_names: bool = True
    converter_sig: bool = False

    def integrity_library(self) -> IntegrityLibrary:
        io = self.tables.io
        if io is None:
            raise TableSetError("integrity requires a locked device table", (IODEV_ROLE,))
        return IntegrityLibrary(self.library.symbols, io.devices, io.slots)

    def identity_sha256(self) -> str:
        digest = sha256(b"simplwin.table-set/v1")
        for role, content, size in self.identities:
            digest.update(f"\x00{role}\x00{content}\x00{size}".encode("ascii"))
        return digest.hexdigest()


def integrity_library_from_snapshot(snapshot: DatasetSnapshot) -> IntegrityLibrary:
    role = next((role for role in LIBRARY_ROLES if snapshot.has_role(role)), None)
    if role is None or not snapshot.has_role(IODEV_ROLE):
        raise TableSetError("integrity requires locked symbol and device tables")
    symbols = parse_library(snapshot.read_bytes(role)).symbols
    io = parse_io_library(snapshot.read_bytes(IODEV_ROLE))
    return IntegrityLibrary(symbols, io.devices, io.slots)


def from_snapshot(snapshot: DatasetSnapshot) -> TableSet:
    missing = tuple(role for role in REQUIRED_ROLES if not snapshot.has_role(role))
    library_role = next((role for role in LIBRARY_ROLES if snapshot.has_role(role)), None)
    if library_role is None:
        missing = (SYMLIB2_ROLE, *missing)
    if missing:
        raise TableSetError("the table snapshot lacks a required role", missing)
    crestron_db, device_db = snapshot.declared_databases
    source_environment, include_dat, boot_device_db = snapshot.host_versions
    blobs = {role: snapshot.read_bytes(role) for role in (library_role, *REQUIRED_ROLES)}
    identities = tuple((role, snapshot.asset(role).sha256, len(blobs[role])) for role in sorted(blobs))
    return _from_blobs(
        blobs,
        library_role,
        identities,
        crestron_db=crestron_db or "",
        device_db=device_db or "",
        source_environment_version=source_environment,
        boot_device_db=boot_device_db,
        include_dat=include_dat or INCLUDE_DAT,
        snippets=snapshot.snippets,
    )


def from_bytes(
    blobs: dict[str, bytes], library_role: str, *, crestron_db: str = "", device_db: str = "",
    source_environment_version: str | None = None, include_dat: str = INCLUDE_DAT, boot_device_db: str | None = None,
    snippets: tuple[str, ...] | None = None,
) -> TableSet:
    identities = tuple((role, sha256(data).hexdigest(), len(data)) for role, data in sorted(blobs.items()))
    return _from_blobs(blobs, library_role, identities, crestron_db=crestron_db, device_db=device_db,
                       source_environment_version=source_environment_version, include_dat=include_dat,
                       boot_device_db=boot_device_db, snippets=snippets)


def _from_blobs(
    blobs: dict[str, bytes], library_role: str, identities: tuple[tuple[str, str, int], ...], *,
    crestron_db: str, device_db: str, source_environment_version: str | None, include_dat: str,
    boot_device_db: str | None, snippets: tuple[str, ...] | None,
) -> TableSet:
    """Use the installation's database versions in the boot manifest."""

    def head(role: str) -> str:
        return blobs[role][:STAMP_WINDOW].decode("latin-1")

    def whole(role: str) -> str:
        return blobs[role].decode("latin-1")

    versions = Versions(
        symbol_library=stamp(head(library_role), RELEASE_PATTERN),
        io_library=stamp(head(IODEV_ROLE), RELEASE_PATTERN),
        include_dat=include_dat,
        input_signals=stamp(whole(INS_G6_ROLE), VERSION_PATTERN),
        output_signals=stamp(whole(OUTS_G6_ROLE), VERSION_PATTERN),
        parameters=stamp(whole(PARM_G6_ROLE), VERSION_PATTERN),
        config=stamp(whole(CVT_CONFIG_ROLE), VERSION_PATTERN),
        crestron_db=crestron_db,
        device_db=device_db,
        boot_device_db=device_db if boot_device_db is None else boot_device_db,
        source_environment=f"SIMPL Windows v{source_environment_version}" if source_environment_version else SOURCE_ENVIRONMENT,
        snippets=snippets,
    )
    tables = Tables(
        parse_methods(blobs[INS_G6_ROLE]),
        parse_methods(blobs[OUTS_G6_ROLE]),
        parse_methods(blobs[PARM_G6_ROLE]),
        parse_io_library(blobs[IODEV_ROLE]),
    )
    config = blobs[CVT_CONFIG_ROLE]
    converter_sig = ini_section(config, "LGCMCVTBIN").get("nosigfileinlpz") == "false"
    return TableSet(parse_library(blobs[library_role]), tables, versions, identities, given_names(config), converter_sig)
