"""Bind a vendor graph and native managed closure to the boot manifest and the source's declared SIMPL+ instances."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from typing import Any, Mapping
import zipfile

from .diff import ArtifactDiffError, _parse_key_values

__all__ = [
    "HYBRID_PACKAGE_SCHEMA",
    "HP_BOOT_UNREADABLE",
    "HP_BOOT_INCOHERENT",
    "HP_SPLUS_LAYER_ABSENT",
    "HP_SPLUS_LAYER_UNEXPECTED",
    "HP_SPLUS_CLOSURE_INCOMPLETE",
    "HP_MANIFEST_MEMBER_MISSING",
    "HybridPackageError",
    "BootProgramLayer",
    "SplusLayerLedger",
    "HybridPackage",
    "read_boot_program_layer",
    "assess_splus_layer",
    "require_complete_splus_layer",
    "compose_hybrid_package",
]

HYBRID_PACKAGE_SCHEMA = "simplwin.hybrid-package/v1"

HP_BOOT_UNREADABLE = "HP-BOOT-UNREADABLE"
HP_BOOT_INCOHERENT = "HP-BOOT-INCOHERENT"
HP_SPLUS_LAYER_ABSENT = "HP-SPLUS-LAYER-ABSENT"
HP_SPLUS_LAYER_UNEXPECTED = "HP-SPLUS-LAYER-UNEXPECTED"
HP_SPLUS_CLOSURE_INCOMPLETE = "HP-SPLUS-CLOSURE-INCOMPLETE"
HP_MANIFEST_MEMBER_MISSING = "HP-MANIFEST-MEMBER-MISSING"

_BOOT_MEMBER = "boot.bt"
_MAX_MANIFEST_MEMBERS = 4096


class HybridPackageError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _sequence(values: Mapping[str, str], section: str, prefix: str, count_key: str):
    """Boot manifest ordinals must form the exact declared run starting at one."""

    declared_raw = values.get(f"{section}/{count_key}")
    if declared_raw is None:
        raise HybridPackageError(
            HP_BOOT_INCOHERENT, f"boot table has no {section}/{count_key}"
        )
    if not declared_raw.isdigit():
        raise HybridPackageError(
            HP_BOOT_INCOHERENT, f"{section}/{count_key} is not a count: {declared_raw!r}"
        )
    declared = int(declared_raw)
    if declared > _MAX_MANIFEST_MEMBERS:
        raise HybridPackageError(
            HP_BOOT_INCOHERENT, f"{section}/{count_key} exceeds the bounded maximum"
        )
    # Canonical ordinals prevent zero-padded keys from aliasing the same manifest entry.
    by_ordinal: dict[int, str] = {}
    marker = f"{section}/{prefix}"
    for key in values:
        if not key.startswith(marker):
            continue
        tail = key[len(marker) :]
        if not tail.isdigit():
            continue
        ordinal = int(tail)
        if ordinal in by_ordinal:
            raise HybridPackageError(
                HP_BOOT_INCOHERENT,
                f"{marker} ordinal {ordinal} is spelled more than one way",
            )
        by_ordinal[ordinal] = key
    present = sorted(by_ordinal)
    if present != list(range(1, declared + 1)):
        raise HybridPackageError(
            HP_BOOT_INCOHERENT,
            f"{marker} ordinals {present or '[]'} are not 1..{declared}",
        )
    return tuple(values[by_ordinal[index]] for index in present)


@dataclass(frozen=True)
class BootProgramLayer:
    logos_splus_exists: bool
    splus_files: tuple[str, ...]
    splus_parameters_file: str
    manifest_members: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "logos_splus_exists": self.logos_splus_exists,
            "splus_files": list(self.splus_files),
            "splus_parameters_file": self.splus_parameters_file,
            "manifest_members": list(self.manifest_members),
        }


def read_boot_program_layer(boot_bytes: bytes) -> BootProgramLayer:
    try:
        values, _order = _parse_key_values(boot_bytes)
    except ArtifactDiffError as exc:
        raise HybridPackageError(HP_BOOT_UNREADABLE, str(exc)) from exc
    if not values:
        raise HybridPackageError(HP_BOOT_UNREADABLE, "boot table has no entries")

    exists_raw = values.get("LG_BOOT_DATA/LogosSPlusExists")
    if exists_raw is None:
        raise HybridPackageError(
            HP_BOOT_INCOHERENT, "boot table has no LG_BOOT_DATA/LogosSPlusExists"
        )
    if exists_raw not in {"True", "False"}:
        raise HybridPackageError(
            HP_BOOT_INCOHERENT,
            f"LogosSPlusExists is {exists_raw!r}, not 'True' or 'False'",
        )

    members = _sequence(
        values, "LG_MANIFEST_INFO", "ManifestEntry", "NumFilesInManifest"
    )
    if not members:
        raise HybridPackageError(HP_BOOT_INCOHERENT, "boot manifest names no members")
    if members[-1] != _BOOT_MEMBER:
        raise HybridPackageError(
            HP_BOOT_INCOHERENT,
            f"boot manifest's last member is {members[-1]!r}, not {_BOOT_MEMBER!r}",
        )
    folded = [name.casefold() for name in members]
    if len(set(folded)) != len(folded):
        raise HybridPackageError(
            HP_BOOT_INCOHERENT, "boot manifest names one member more than once"
        )

    splus_files = _sequence(
        values, "LG_SPLUS_INFO", "LogosSplusFilename", "LogosNumSplusFiles"
    )
    return BootProgramLayer(
        logos_splus_exists=exists_raw == "True",
        splus_files=splus_files,
        splus_parameters_file=values.get("LG_SPLUS_INFO/SPlusParametersFile", ""),
        manifest_members=members,
    )


@dataclass(frozen=True)
class SplusLayerLedger:
    """Compare expanded source SmC=103 instances against the graph's emitted kind -48 records."""

    declared_instances: int
    emitted_records: int
    boot_logos_splus_exists: bool
    boot_splus_files: tuple[str, ...]
    supplied_managed_files: tuple[str, ...]

    @property
    def deficit(self) -> int:
        return self.declared_instances - self.emitted_records

    @property
    def complete(self) -> bool:
        return self.deficit == 0 and (
            self.declared_instances == 0 or self.boot_logos_splus_exists
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "declared_instances": self.declared_instances,
            "emitted_records": self.emitted_records,
            "deficit": self.deficit,
            "complete": self.complete,
            "boot_logos_splus_exists": self.boot_logos_splus_exists,
            "boot_splus_files": list(self.boot_splus_files),
            "supplied_managed_files": list(self.supplied_managed_files),
        }


def assess_splus_layer(
    *,
    declared_instances: int,
    emitted_records: int,
    boot: BootProgramLayer,
    managed_closure: Mapping[str, bytes],
) -> SplusLayerLedger:
    if declared_instances < 0 or emitted_records < 0:
        raise HybridPackageError(
            HP_BOOT_INCOHERENT, "instance and record counts cannot be negative"
        )
    return SplusLayerLedger(
        declared_instances=declared_instances,
        emitted_records=emitted_records,
        boot_logos_splus_exists=boot.logos_splus_exists,
        boot_splus_files=boot.splus_files,
        supplied_managed_files=tuple(sorted(managed_closure)),
    )


def require_complete_splus_layer(ledger: SplusLayerLedger) -> None:
    if ledger.deficit > 0:
        raise HybridPackageError(
            HP_SPLUS_LAYER_ABSENT,
            f"the program declares {ledger.declared_instances} SIMPL+ "
            f"instance(s) but the graph half emitted {ledger.emitted_records} "
            f"kind -48 record(s): {ledger.deficit} missing. The graph half was "
            "compiled without the vendor SIMPL+ compiler, and this repository "
            "cannot yet emit that record layer for this program",
        )
    if ledger.deficit < 0:
        raise HybridPackageError(
            HP_SPLUS_LAYER_UNEXPECTED,
            f"the graph half emitted {ledger.emitted_records} kind -48 "
            f"record(s) for {ledger.declared_instances} declared SIMPL+ "
            "instance(s): more records than instances is not a shape this "
            "composer can account for",
        )
    if ledger.declared_instances and not ledger.boot_logos_splus_exists:
        raise HybridPackageError(
            HP_SPLUS_LAYER_ABSENT,
            f"the program declares {ledger.declared_instances} SIMPL+ "
            "instance(s) and the graph half emitted their records, but its boot "
            "table says LogosSPlusExists=False: the processor would not load "
            "the managed half",
        )
    supplied = {name.casefold() for name in ledger.supplied_managed_files}
    missing = [
        name for name in ledger.boot_splus_files if name.casefold() not in supplied
    ]
    if missing:
        raise HybridPackageError(
            HP_SPLUS_CLOSURE_INCOMPLETE,
            f"the boot table names {len(missing)} managed file(s) the supplied "
            f"closure does not carry: {', '.join(sorted(missing))}",
        )


@dataclass(frozen=True)
class HybridPackage:
    stem: str
    payload: bytes
    members: tuple[str, ...]
    ledger: SplusLayerLedger

    @property
    def sha256(self) -> str:
        return sha256(self.payload).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": HYBRID_PACKAGE_SCHEMA,
            "stem": self.stem,
            "bytes": len(self.payload),
            "sha256": self.sha256,
            "members": list(self.members),
            "splus_layer": self.ledger.to_dict(),
        }


def compose_hybrid_package(
    stem: str,
    *,
    graph_artifacts: Mapping[str, bytes],
    managed_closure: Mapping[str, bytes],
    boot_bytes: bytes,
    declared_instances: int,
    emitted_records: int,
) -> HybridPackage:
    boot = read_boot_program_layer(boot_bytes)
    ledger = assess_splus_layer(
        declared_instances=declared_instances,
        emitted_records=emitted_records,
        boot=boot,
        managed_closure=managed_closure,
    )
    require_complete_splus_layer(ledger)

    available: dict[str, bytes] = {}
    for source in (graph_artifacts, managed_closure):
        for name, payload in source.items():
            folded = name.casefold()
            if folded in available and available[folded] != payload:
                raise HybridPackageError(
                    HP_BOOT_INCOHERENT,
                    f"member {name!r} was supplied twice with different bytes",
                )
            available[folded] = payload
    available[_BOOT_MEMBER.casefold()] = boot_bytes

    absent = [name for name in boot.manifest_members if name.casefold() not in available]
    if absent:
        raise HybridPackageError(
            HP_MANIFEST_MEMBER_MISSING,
            f"the boot manifest names {len(absent)} member(s) no supplied half "
            f"carries: {', '.join(absent)}",
        )

    out = BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in boot.manifest_members:
            info = zipfile.ZipInfo(name, date_time=(2000, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, available[name.casefold()])
    return HybridPackage(
        stem=stem,
        payload=out.getvalue(),
        members=boot.manifest_members,
        ledger=ledger,
    )
