from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .byte_offset import first_difference
from .diff import (
    MAX_ENTRY_BYTES, REPORT_SCHEMA, ArchiveEntry, ArtifactDiffError, _SOURCE_KEY,
    _compare_entry, _digest, _parse_key_values, _parse_sig,
    _read_regular, _snapshot, _structure_changes, load_lpz,
)
from .hybrid_package import read_boot_program_layer
from .managed_assembly import CLASSIFIED_MANAGED_VARIANCE


SignalInput = tuple[str, str, bytes]


def _counts(statuses: Iterable[str]) -> str:
    return ", ".join(f"{count} {status}" for status, count in sorted(Counter(statuses).items())) or "none"


def format_summary(report: dict[str, Any]) -> str:
    parts = report["parts"]
    rows = report["entries"]["reports"]
    image = next((row for row in rows if row["name"] == parts["program_image"]), {})
    core = parts["logic_core"]
    if "before_executable_record_count" in image:
        count = image["before_executable_record_count"]
        if count == image["after_executable_record_count"]:
            core += f" ({count:,} records)"
        else:
            core += f" ({count:,} to {image['after_executable_record_count']:,} records)"
    header = parts["image_header"]
    boot = next((row for row in rows if row["name"].lower() == "boot.bt"), {})
    fields = Counter(boot.get("field_verdicts", {}).values())
    boot_text = boot.get("status", "absent")
    if fields:
        labels = {"stamp": "stamp" if fields["stamp"] == 1 else "stamps", "source-archive": "source declaration"}
        changes = ", ".join(f"{count} {labels.get(key, key)}" for key, count in sorted(fields.items()))
        boot_text += f" ({changes})"
    sources = set(parts["source_archives"])
    other = [row["status"] for row in rows if row["name"] not in sources
             and row["name"] != parts["program_image"] and row["name"].lower() != "boot.bt"
             and not row["name"].lower().endswith(".sig") and row["status"] != "rebuilt"]
    source = _counts(row["status"] for row in rows if row["name"] in sources)
    return "\n".join([
        report["status"],
        f"Logic core {core} | Header {header} | Signal table {parts['signal_table']['status']}",
        f"Boot {boot_text} | Packed source {source}",
        f"Rebuilt assemblies {parts['rebuilt_assembly_count']} (behaviour untested) | Other members {_counts(other)}",
        f"ZIP timestamps changed {len(report['archive_metadata']['timestamp_changed_entries'])}"
        f" | DOS file attributes changed {len(report['archive_metadata']['dos_file_attributes'])}",
    ])


def _boot(entries: dict[str, ArchiveEntry]) -> tuple[dict[str, str], dict[str, str]]:
    entry = next((item for item in entries.values() if item.name.casefold() == "boot.bt"), None)
    if entry is None:
        return {}, {}
    try:
        values, _ = _parse_key_values(entry.data)
    except ArtifactDiffError:
        return {}, {}
    try:
        layer = read_boot_program_layer(entry.data)
    except ValueError:
        return values, {}
    if not layer.logos_splus_exists or len({n.casefold() for n in layer.splus_files}) != len(layer.splus_files):
        return values, {}
    modules = {}
    manifest = set(layer.manifest_members)
    for ordinal, name in enumerate(layer.splus_files, 1):
        key = f"LG_SPLUS_INFO/LogosSplusFilename{ordinal}"
        if name in manifest and name.lower().endswith(".dll") and values.get(key) == name:
            modules[name] = key
    return values, modules


def _source_declaration(
    image: str, before: dict[str, str], after: dict[str, str],
    left: dict[str, ArchiveEntry], right: dict[str, ArchiveEntry],
) -> str | None:
    if not image or (_SOURCE_KEY in before) == (_SOURCE_KEY in after):
        return None
    values, entries = (before, left) if _SOURCE_KEY in before else (after, right)
    stem = image[:-4]
    name = values[_SOURCE_KEY]
    if name != stem + "_archive.zip" or name not in entries:
        return None
    try:
        packed = _snapshot(entries[name].data)
    except ArtifactDiffError:
        return None
    files = {item.name for item in packed.entries}
    program = values.get("LG_BOOT_DATA/SMWFileName", "")
    if program.lower().endswith(".smw") and program in files and stem + "_Manifest.arcv" in files:
        return name
    return None


def _signal_inputs(entries: dict[str, ArchiveEntry], path: Path) -> list[SignalInput]:
    inputs = [("member", item.name, item.data) for item in entries.values() if item.name.lower().endswith(".sig")]
    sidecar = path.with_suffix(".sig")
    try:
        data = _read_regular(sidecar, "SIG", MAX_ENTRY_BYTES)
    except FileNotFoundError:
        pass
    else:
        inputs.append(("sidecar", sidecar.name, data))
    return inputs


def _signal_report(left: list[SignalInput], right: list[SignalInput]) -> dict[str, Any]:
    report: dict[str, Any] = {}
    for side, inputs in (("before", left), ("after", right)):
        report[side] = [
            {"location": kind, "name": name, "sha256": _digest(data)} for kind, name, data in inputs
        ]
    for side, inputs in (("before", left), ("after", right)):
        if sum(kind == "member" for kind, _, _ in inputs) > 1:
            return {**report, "status": "unclassified", "reason": f"multiple {side} SIG members"}
        if len(inputs) == 2 and inputs[0][2] != inputs[1][2]:
            return {
                **report, "status": "unclassified", "reason": f"{side} member and sidecar disagree",
                "difference_offset": first_difference(inputs[0][2], inputs[1][2]),
            }
    if not left or not right:
        return {**report, "status": "absent" if not left and not right else "missing"}
    a, b = left[0][2], right[0][2]
    if a != b:
        report["difference_offset"] = first_difference(a, b)
    try:
        _parse_sig(a)
        if a != b:
            _parse_sig(b)
    except ArtifactDiffError as exc:
        return {**report, "status": "unclassified", "reason": str(exc)}
    return {**report, "status": "identical" if a == b else "different"}


def compare_packages(before_path: str | Path, after_path: str | Path) -> dict[str, Any]:
    before, after = load_lpz(before_path), load_lpz(after_path)
    left = {item.name: item for item in before.entries}
    right = {item.name: item for item in after.entries}
    common = left.keys() & right.keys()
    added, removed = sorted(right.keys() - common), sorted(left.keys() - common)
    left_boot, left_modules = _boot(left)
    right_boot, right_modules = _boot(right)
    image = left_boot.get("LG_BOOT_DATA/BinFileName", "")
    if image != right_boot.get("LG_BOOT_DATA/BinFileName") or image not in common or not image.lower().endswith(".bin"):
        image = ""
    source = _source_declaration(image, left_boot, right_boot, left, right)
    reports = []
    for name in sorted(common):
        key = left_modules.get(name)
        bound = key is not None and key == right_modules.get(name)
        row = _compare_entry(
            name, left[name].data, right[name].data, boot_module=name if bound else None, source_name=source,
        )
        if row["status"] == "rebuilt":
            row["boot_key"] = key
        reports.append(row)
    for names, entries, status in ((added, right, "added"), (removed, left, "removed")):
        for name in names:
            reports.append({
                "name": name, "status": status, "parser": "inventory",
                "sha256": entries[name].sha256, "declared_source_archive": name == source,
            })
    signals = _signal_report(_signal_inputs(left, Path(before_path)), _signal_inputs(right, Path(after_path)))
    stamped = []
    structural = {}
    dos_attributes = {}
    for name in sorted(common):
        a, b = left[name], right[name]
        if a.date_time != b.date_time:
            stamped.append(name)
        changes = _structure_changes(a, b)
        if changes:
            structural[name] = changes
        # DOS normal, archive and not-content-indexed flags describe the packaged file.
        if (changes == ["external_attr"] and a.create_system == b.create_system == 0
                and {a.external_attr, b.external_attr} in ({0x20, 0x80}, {0x20, 0x2020})):
            dos_attributes[name] = [a.external_attr, b.external_attr]

    order_changed = list(left) != list(right)
    common_order_changed = [n for n in left if n in common] != [n for n in right if n in common]
    comment_changed = before.comment_sha256 != after.comment_sha256
    statuses = {row["status"] for row in reports}
    encoding_changed = (before.sha256 != after.sha256 and statuses == {"identical"}
                        and not (order_changed or comment_changed or structural or stamped))
    rebuilt = sum(row["status"] == "rebuilt" for row in reports)
    bins = [row for row in reports if row["name"].lower().endswith(".bin")]
    image_row = next((row for row in bins if row["name"] == image), bins[0] if len(bins) == 1 else {})
    unavailable = "absent" if not bins else "unclassified"
    if image_row.get("status") in {"added", "removed"}:
        unavailable = "missing"
    core = image_row.get("core_status", unavailable)
    header = image_row.get("header_status", unavailable)
    if "unclassified" in statuses or signals["status"] == "unclassified" or encoding_changed:
        status = "unclassified"
    elif (
        "different" in statuses or signals["status"] in {"different", "missing"}
        or common_order_changed or comment_changed or structural.keys() - dos_attributes.keys()
        or (set(added) | set(removed)) - {source}
    ):
        status = "different"
    elif source or rebuilt:
        verified = (image and core == signals["status"] == "identical"
                    and header in {"identical", "classified-rebuild-variance-only"})
        status = "core-matched" if verified else "unclassified"
    elif structural or order_changed:
        status = "different"
    elif "classified-rebuild-variance-only" in statuses or stamped:
        status = "classified-rebuild-variance-only"
    else:
        status = "identical"
    return {
        "schema_version": REPORT_SCHEMA, "status": status,
        "before": {"sha256": before.sha256, "bytes": before.bytes},
        "after": {"sha256": after.sha256, "bytes": after.bytes},
        "parts": {
            "program_image": image_row.get("name"), "logic_core": core, "image_header": header,
            "signal_table": signals, "rebuilt_assembly_count": rebuilt,
            "source_archives": sorted(name for name in left.keys() | right.keys() if name.lower().endswith("_archive.zip")),
        },
        "entries": {"added": added, "removed": removed, "order_changed": order_changed, "reports": reports},
        "archive_metadata": {
            "timestamp_changed_entries": stamped, "structural_changed_entries": list(structural),
            "changed_fields": structural, "dos_file_attributes": dos_attributes,
            "common_order_changed": common_order_changed, "comment_changed": comment_changed,
            "unclassified_encoding_changed": encoding_changed,
        },
        "claims": {
            "classified_rebuild_variance": [
                "ZIP entry timestamps", "boot.bt CompileDateTime", "boot.bt EventSchedBitMask",
                "LeadingREM Compiled On", "LeadingREM Source File/Program File path metadata",
                "source archive member timestamps", *CLASSIFIED_MANAGED_VARIANCE,
            ],
            "unclassified_differences_are_never_normalized": True,
            "semantic_equivalence_proven": False, "runtime_equivalence_proven": False,
        },
    }
