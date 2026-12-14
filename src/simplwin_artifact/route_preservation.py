"""Preserve the in-program route's locked dependencies before replacing its hosting slot."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from typing import Any

from .diff import _parse_bin, _parse_key_values, load_lpz
from .hybrid_package import read_boot_program_layer
from .managed_assembly import compare_managed_assemblies, parse_managed_assembly

_PREFIX = (4, 15, 10, 11, 12, 13, 3, 3, 5, 43)
_MAX_BOOT_BYTES = 1024 * 1024
_MAX_DEPENDENCIES = 32
_MAX_DEPENDENCY_BYTES = 64 * 1024 * 1024


class RoutePreservationError(ValueError):
    def __init__(self, code: str, message: str, *, report: dict[str, Any] | None = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.report = report


def _route():
    from simplwin_session.route import remote_route

    route = remote_route()
    if route.module is None:
        raise ValueError("the site profile names no in-program route module")
    return route


def report_schema() -> str:
    from simplwin_session.route import remote_route

    return f"simplwin.{remote_route().label}-route-preservation/v1"


def _code(reason: str) -> str:
    from simplwin_session.route import remote_route

    try:
        return remote_route().code(reason)
    except ValueError:
        return f"ROUTE-{reason}"


def _inventory(path: str | Path) -> tuple[dict[str, Any], dict[str, bytes]]:
    route = _route()
    module, library = f"{route.module}.dll".casefold(), f"{route.library}.dll".casefold()

    def protected(name: str) -> bool:
        folded = name.casefold()
        return (folded.endswith(".dll") and folded.startswith(route.dependency_prefixes)) or (
            folded in route.dependency_files or folded in {module, library})

    snapshot = load_lpz(path)
    entries = {entry.name.casefold(): entry for entry in snapshot.entries}
    boot = entries.get("boot.bt")
    if boot is None or not 1 <= len(boot.data) <= _MAX_BOOT_BYTES:
        raise ValueError("one bounded root boot.bt is required")
    layer = read_boot_program_layer(boot.data)
    manifest = {name.casefold() for name in layer.manifest_members}
    if manifest != set(entries):
        raise ValueError("boot manifest differs from the packaged member inventory")
    splus = {name.casefold() for name in layer.splus_files}
    if not layer.logos_splus_exists or not {module, library} <= splus:
        raise ValueError(f"boot table does not load {route.module}.dll and {route.library}.dll")
    values, _ = _parse_key_values(boot.data)
    bin_name = values.get("LG_BOOT_DATA/BinFileName", "").casefold()
    if bin_name not in entries or "/" in bin_name or not bin_name.endswith(".bin"):
        raise ValueError("boot table names no flat packaged BIN")
    instances = []
    for record in _parse_bin(entries[bin_name].data):
        if record.kind != -48 or tuple(field.type_id for field in record.fields[:10]) != _PREFIX:
            continue
        if record.fields[7].payload.decode("utf-16le").casefold() != module:
            continue
        if not record.name or len(record.fields[6].payload) > 4096:
            raise ValueError(f"{route.module} instance has an unclassified record shape")
        record.fields[6].payload.decode("utf-16le")
        parameters = b"".join(
            field.type_id.to_bytes(4, "little") + len(field.payload).to_bytes(4, "little") + field.payload
            for field in (record.fields[6], *record.fields[10:])
        )
        instances.append({"label": record.name, "parameters_sha256": sha256(parameters).hexdigest()})
    if len(instances) != 1:
        raise ValueError(f"exactly one active {route.module} BIN instance is required")
    members = {}
    facts = []
    total = 0
    for entry in snapshot.entries:
        if not protected(entry.name):
            continue
        folded = entry.name.casefold()
        total += len(entry.data)
        if len(members) >= _MAX_DEPENDENCIES or total > _MAX_DEPENDENCY_BYTES:
            raise ValueError("route dependency inventory exceeds its bounded limit")
        if "/" in entry.name or not entry.data:
            raise ValueError("route dependencies must be nonempty flat members")
        if folded.endswith(".dll"):
            if folded not in splus:
                raise ValueError("a route assembly is absent from the boot SIMPL+ list")
            parse_managed_assembly(entry.data)
        members[folded] = entry.data
        facts.append({"name": entry.name, "bytes": len(entry.data), "sha256": entry.sha256})
    if not {module, library} <= set(members):
        raise ValueError(f"{route.module}.dll or {route.library}.dll is missing")
    return {
        "package_sha256": snapshot.sha256,
        "boot_sha256": boot.sha256,
        "bin_sha256": entries[bin_name].sha256,
        "instance": instances[0],
        "members": sorted(facts, key=lambda item: item["name"].casefold()),
    }, members


def route_inventory(path: str | Path) -> dict[str, Any]:
    try:
        return _inventory(path)[0]
    except (OSError, ValueError) as exc:
        raise RoutePreservationError(_code("DEPENDENCY-INVALID"), str(exc)) from exc


def require_route_preservation(candidate: str | Path, incumbent: str | Path) -> dict[str, Any]:
    inventories, payloads = {}, {}
    for label, path in (("incumbent", incumbent), ("candidate", candidate)):
        try:
            inventories[label], payloads[label] = _inventory(path)
        except (OSError, ValueError) as exc:
            raise RoutePreservationError(_code("DEPENDENCY-INVALID"), f"{label}: {exc}") from exc
    before, after = payloads["incumbent"], payloads["candidate"]
    changes = []
    for name, original in before.items():
        replacement = after.get(name)
        if replacement is None:
            status = "missing"
        elif name.endswith(".dll"):
            status = compare_managed_assemblies(original, replacement)["status"]
        else:
            status = "identical" if original == replacement else "different"
        changes.append({"name": name, "status": status})
    checks = {
        "dependency_set_preserved": set(before) == set(after),
        "implementations_preserved": all(item["status"] in {"identical", "classified-rebuild-variance-only"} for item in changes),
        "instance_parameters_preserved": inventories["incumbent"]["instance"]["parameters_sha256"] == inventories["candidate"]["instance"]["parameters_sha256"],
    }
    report = {
        "schema_version": report_schema(),
        "passed": all(checks.values()),
        **inventories,
        "checks": checks,
        "dependencies": sorted(changes, key=lambda item: item["name"]),
        "claims": {"route_recovery_verified": False, "signal_bindings_verified": False, "runtime_behavior_verified": False},
    }
    if not report["passed"]:
        raise RoutePreservationError(
            _code("DEPENDENCY-CHANGED"),
            "the candidate changes its only route's program dependency; use an independent node for this update",
            report=report,
        )
    return report
