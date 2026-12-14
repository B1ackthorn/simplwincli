"""Admit a zero-asset lock only when the entrypoint closure proves the program needs no external assets."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .contracts import ProjectContractError, ProjectManifest


CARRIAGE_SCHEMA = "simplwin.project-carriage/v1"

SUPPORTED_PROJECT_TYPES = frozenset({"smw"})
SUPPORTED_ENTRYPOINT_SUFFIXES = frozenset({".smw"})

# Editor folders carry no asset of their own.
CONTAINER_SMC = 156
MODULE_INSTANCE_SMC = 155

MODULE_SOURCE_SUFFIXES = ("umc", "usp", "clz")

EXTERNAL_CARRIAGES = frozenset({"user-macro", "SIMPL+", "SIMPL#", "device"})

LOCAL_CARRIAGES = frozenset({"builtin", "folder"})

MAX_ENTRYPOINTS = 64


class ZeroAssetClosureError(ProjectContractError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class CarriageClosure:
    proven: bool
    profile: str
    entrypoints: tuple[str, ...]
    symbols: int
    code: str | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CARRIAGE_SCHEMA,
            "external_asset_carriage": not self.proven,
            "proven": self.proven,
            "profile": self.profile,
            "entrypoints": list(self.entrypoints),
            "classified_symbols": self.symbols,
            "code": self.code,
            "reason": self.reason,
        }


def prove_no_external_carriage(
    manifest: ProjectManifest, project_root: str | Path | None
) -> CarriageClosure:
    if project_root is None:
        raise ZeroAssetClosureError(
            "PROJECT-CLOSURE-UNBOUNDED",
            "a project that resolves no asset can only be admitted from its own "
            "bounded source closure, and no project_root was supplied",
        )
    if manifest.project_type not in SUPPORTED_PROJECT_TYPES:
        raise ZeroAssetClosureError(
            "PROJECT-CLOSURE-UNSUPPORTED",
            f"project_type {manifest.project_type!r} carries assets this closure "
            "cannot decide; only "
            + "/".join(sorted(SUPPORTED_PROJECT_TYPES))
            + " projects may resolve to no asset",
        )
    if manifest.overrides:
        raise ZeroAssetClosureError(
            "PROJECT-CLOSURE-OVERRIDE-DECLARED",
            f"{len(manifest.overrides)} manifest override(s) name assets by "
            "identity, so this project does carry external assets and its lock "
            "must resolve them",
        )
    if len(manifest.entrypoints) > MAX_ENTRYPOINTS:
        raise ZeroAssetClosureError(
            "PROJECT-CLOSURE-UNSUPPORTED",
            f"{len(manifest.entrypoints)} entrypoints exceed the {MAX_ENTRYPOINTS} "
            "this closure will read",
        )
    for entrypoint in manifest.entrypoints:
        suffix = PurePosixPath(entrypoint).suffix.casefold()
        if suffix not in SUPPORTED_ENTRYPOINT_SUFFIXES:
            raise ZeroAssetClosureError(
                "PROJECT-CLOSURE-UNSUPPORTED",
                f"entrypoint {entrypoint} has suffix {suffix or '(none)'}, whose "
                "asset carriage this closure cannot decide",
            )

    root = Path(project_root).expanduser().absolute()
    symbols = 0
    for entrypoint in manifest.entrypoints:
        symbols += _prove_one_source(root, entrypoint)
    return CarriageClosure(
        True,
        _PROFILE_ID(),
        tuple(manifest.entrypoints),
        symbols,
    )


def _PROFILE_ID() -> str:
    from simpl_compiler.closure import PROFILE_ID

    return str(PROFILE_ID)


def _prove_one_source(root: Path, entrypoint: str) -> int:
    from simpl_compiler.closure import analyze_document_closure
    from smw_parser.parse_smw import Program
    from smw_parser.render_smw import classify_module

    source = root.joinpath(*PurePosixPath(entrypoint).parts)
    try:
        program = Program.load(source)
    except (OSError, ValueError, KeyError, IndexError) as exc:
        raise ZeroAssetClosureError(
            "PROJECT-CLOSURE-UNREADABLE",
            f"entrypoint {entrypoint} could not be parsed, so its carriage is "
            f"unknown rather than empty: {exc}",
        ) from exc
    try:
        closure = analyze_document_closure(program, source)
    except (OSError, ValueError) as exc:
        raise ZeroAssetClosureError(
            "PROJECT-CLOSURE-UNREADABLE",
            f"entrypoint {entrypoint} has no whole-document closure: {exc}",
        ) from exc
    if not closure.success:
        codes = sorted({issue.code for issue in closure.issues})
        raise ZeroAssetClosureError(
            "PROJECT-CLOSURE-UNCLASSIFIED",
            f"entrypoint {entrypoint} is outside the bounded closure profile "
            f"({', '.join(codes)}), so this document's asset carriage is "
            "undecided, not empty",
        )

    devices = len(program.devices)
    if devices != 1:
        raise ZeroAssetClosureError(
            "PROJECT-CLOSURE-DEVICE-CARRIAGE",
            f"entrypoint {entrypoint} declares {devices} devices; a device "
            "beyond the program's own root may carry an SDK or driver asset",
        )

    for symbol in program.symbols.values():
        name = symbol.name or ""
        if symbol.smc == MODULE_INSTANCE_SMC:
            raise ZeroAssetClosureError(
                "PROJECT-CLOSURE-MODULE-CARRIAGE",
                f"entrypoint {entrypoint} instantiates a module (symbol "
                f"{symbol.handle}, SmC={MODULE_INSTANCE_SMC}); its source is an "
                "asset the lock must resolve from the catalog",
            )
        lowered = name.casefold()
        if any(lowered.endswith(f".{suffix}") for suffix in MODULE_SOURCE_SUFFIXES):
            raise ZeroAssetClosureError(
                "PROJECT-CLOSURE-MODULE-CARRIAGE",
                f"entrypoint {entrypoint} names a module source at symbol "
                f"{symbol.handle}; its bytes are an asset the lock must resolve",
            )
        if getattr(symbol, "device_handle", None) is not None:
            raise ZeroAssetClosureError(
                "PROJECT-CLOSURE-DEVICE-CARRIAGE",
                f"entrypoint {entrypoint} binds symbol {symbol.handle} to a "
                "device; a device definition may carry an SDK or driver asset",
            )
        identity = classify_module(
            symbol, is_folder=not symbol.inputs and not symbol.outputs
        )
        if identity.carriage in EXTERNAL_CARRIAGES:
            raise ZeroAssetClosureError(
                "PROJECT-CLOSURE-MODULE-CARRIAGE",
                f"entrypoint {entrypoint} carries a {identity.carriage} symbol at "
                f"{symbol.handle}, which the locked catalog must supply",
            )
        if identity.carriage not in LOCAL_CARRIAGES:
            raise ZeroAssetClosureError(
                "PROJECT-CLOSURE-UNCLASSIFIED",
                f"entrypoint {entrypoint} has a symbol at {symbol.handle} whose "
                f"carriage is {identity.carriage!r}, which this closure does not "
                "classify either way",
            )
        if symbol.smc != CONTAINER_SMC and identity.carriage == "folder":
            raise ZeroAssetClosureError(
                "PROJECT-CLOSURE-UNCLASSIFIED",
                f"entrypoint {entrypoint} has an unwired symbol at "
                f"{symbol.handle} (SmC={symbol.smc}) that is not a container",
            )
    return len(program.symbols)
