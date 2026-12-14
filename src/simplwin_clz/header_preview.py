"""Emulate SPlusCC's SIMPL+ declarations for #USER_SIMPLSHARP_LIBRARY from managed metadata."""

from __future__ import annotations

from dataclasses import dataclass
from difflib import unified_diff
from hashlib import sha256
from pathlib import Path
from typing import Any, Iterable, Sequence

from simplwin_clz.assembly_safety import (
    REFUSAL_FIELD_TYPE,
    REFUSAL_INPUT,
    REFUSAL_METADATA,
    REFUSAL_UNSAFE,
    AssemblyInput,
    AssemblySafetyResult,
    analyze_assembly_set,
    read_assembly_declarations,
)


PREVIEW_SCHEMA = "simplwin.simplplus-header-preview/v1"
DIFF_SCHEMA = "simplwin.simplplus-header-diff/v1"
EMULATION_MODEL = "simplwin.simplplus-header-emulation/v1"

HEADER_REFUSAL_INPUT = "SPLUS-HEADER-INPUT"
HEADER_REFUSAL_METADATA = "SPLUS-HEADER-METADATA"
HEADER_REFUSAL_DIFF_INPUT = "SPLUS-HEADER-DIFF-INPUT"

MAX_ASSEMBLIES = 64
MAX_RENDERED_TYPES = 5000
MAX_RENDERED_MEMBERS = 5000

_SAFETY_TO_HEADER_REFUSAL = {
    REFUSAL_INPUT: HEADER_REFUSAL_INPUT,
    REFUSAL_METADATA: HEADER_REFUSAL_METADATA,
    REFUSAL_FIELD_TYPE: HEADER_REFUSAL_METADATA,
}

_COLLISION_REASON = (
    "SIMPL+ identifies a SIMPL# type by its simple name only and compares that "
    "name case-insensitively, so two declarations that differ solely by "
    "namespace or by case cannot both be named from SIMPL+"
)
_HIERARCHICAL_REASON = (
    "a static field whose type lives in a hierarchical (dotted) namespace is "
    "not resolvable through the flat name SIMPL+ generates for it"
)

_CONVENTIONS = (
    "types, fields, and methods are rendered from TypeDef, Field, and MethodDef "
    "rows regardless of accessibility, exactly as the assembly-safety rules read them",
    "SIMPL+ scalars are spelled only for System.UInt16, System.Int16, "
    "System.UInt32, System.Int32, System.String, and "
    "Crestron.SimplSharp.SimplSharpString; every other named type except a "
    "delegate or a generic type (open or instantiated) is rendered as an "
    "object handle under its simple name, with its own full type name carried "
    "as a trailing comment so two handles sharing one simple name stay "
    "distinguishable in the header text",
    "a function is spelled <SIMPL+ return type>_FUNCTION, or FUNCTION when it "
    "returns void; this composition is this emulation's own convention",
    "parameter names are not carried in a method signature and are never invented",
    "any declaration outside the mapped surface is rendered as an "
    "`// unsupported:` comment and never as a fabricated declaration",
    "a one-dimensional array (vector) is rendered as `T[]`; a multi-dimensional "
    "array, a jagged array, an unmanaged pointer, a delegate type, and a "
    "generic type (open or instantiated) have no SIMPL+ spelling and are "
    "reported unrepresentable with their own reason and their own member key, "
    "whether declared as a member's type or as a type declaration itself",
    "a method parameter that renders as an object handle carries its own full "
    "type name as an inline comment, exactly like a field or a return type, so "
    "two parameters sharing one simple name stay distinguishable in the "
    "header text",
)
_UNPROVEN = (
    "byte identity, ordering, spacing, and comment text of vendor SPlusCC "
    "generated headers are unverified and unclaimed",
    "properties, events, and by-reference members are counted and disclosed "
    "but not rendered; delegate types, generic instantiations, and open "
    "generic types -- whether declared as a member's type or as a type "
    "declaration itself -- are counted and disclosed as unrepresentable "
    "declarations, also not rendered",
)


@dataclass(frozen=True)
class HeaderPreviewResult:
    assembly_set_sha256: str
    refusal_code: str | None
    safety: AssemblySafetyResult
    header: str | None
    declarations: tuple[dict[str, Any], ...]
    findings: tuple[dict[str, Any], ...]
    coverage: dict[str, Any]
    errors: tuple[dict[str, Any], ...]

    @property
    def success(self) -> bool:
        return self.refusal_code is None

    @property
    def header_sha256(self) -> str | None:
        if self.header is None:
            return None
        return sha256(self.header.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "schema_version": PREVIEW_SCHEMA,
            "success": self.success,
            "refusal_code": self.refusal_code,
            "assembly_set_sha256": self.assembly_set_sha256,
            "emulation": _emulation_block(),
            "assemblies": [dict(item) for item in self.safety.assemblies],
            "safety": {
                "safe": self.safety.safe,
                "refusal_code": self.safety.refusal_code,
                "would_refuse_packaging": not self.safety.safe,
                "collision_count": len(self.safety.collisions),
                "hierarchical_static_field_count": len(
                    self.safety.hierarchical_static_fields
                ),
            },
            "errors": [dict(item) for item in self.errors],
        }
        if not self.success:
            return value
        value["header"] = self.header
        value["header_sha256"] = self.header_sha256
        value["header_line_count"] = len((self.header or "").splitlines())
        value["declarations"] = [dict(item) for item in self.declarations]
        value["findings"] = [dict(item) for item in self.findings]
        value["coverage"] = dict(self.coverage)
        return value


@dataclass(frozen=True)
class HeaderDiffResult:
    baseline: HeaderPreviewResult
    upgrade: HeaderPreviewResult
    refusal_code: str | None
    header_diff: tuple[str, ...]
    semantic_diff: dict[str, Any]
    finding_diff: dict[str, Any]
    errors: tuple[dict[str, Any], ...]

    @property
    def success(self) -> bool:
        return self.refusal_code is None

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "schema_version": DIFF_SCHEMA,
            "success": self.success,
            "refusal_code": self.refusal_code,
            "emulation": _emulation_block(),
            "baseline": _side_summary(self.baseline),
            "upgrade": _side_summary(self.upgrade),
            "errors": [dict(item) for item in self.errors],
        }
        if not self.success:
            return value
        value["identical_header"] = (
            self.baseline.header_sha256 == self.upgrade.header_sha256
        )
        value["header_diff"] = list(self.header_diff)
        value["semantic_diff"] = dict(self.semantic_diff)
        value["finding_diff"] = dict(self.finding_diff)
        value["upgrade_verdict"] = _verdict(self.baseline, self.upgrade)
        return value


def preview_assembly_set(
    assemblies: Iterable[AssemblyInput],
) -> HeaderPreviewResult:
    supplied = tuple(assemblies)
    safety = analyze_assembly_set(supplied)
    bound_errors: list[dict[str, Any]] = []
    if len(supplied) > MAX_ASSEMBLIES:
        bound_errors.append(
            {
                "assembly": None,
                "code": "assembly_set_too_large",
                "detail": f"an assembly set may name at most {MAX_ASSEMBLIES} files",
            }
        )
    declarations: tuple[Any, ...] = ()
    declaration_errors: tuple[dict[str, Any], ...] = ()
    if not bound_errors and safety.refusal_code in (None, REFUSAL_UNSAFE):
        declarations, declaration_errors = read_assembly_declarations(supplied)
        if not declaration_errors:
            type_total = sum(len(item.types) for item in declarations)
            member_total = sum(
                len(declared["fields"]) + len(declared["methods"])
                for item in declarations
                for declared in item.types
            )
            if type_total > MAX_RENDERED_TYPES:
                bound_errors.append(
                    {
                        "assembly": None,
                        "code": "declared_type_set_too_large",
                        "detail": (
                            "a rendered set may declare at most "
                            f"{MAX_RENDERED_TYPES} types; this set declares "
                            f"{type_total}"
                        ),
                    }
                )
            if member_total > MAX_RENDERED_MEMBERS:
                bound_errors.append(
                    {
                        "assembly": None,
                        "code": "declared_member_set_too_large",
                        "detail": (
                            "a rendered set may declare at most "
                            f"{MAX_RENDERED_MEMBERS} fields and methods combined; "
                            f"this set declares {member_total}"
                        ),
                    }
                )
            if bound_errors:
                declarations = ()
    errors = tuple(
        sorted(
            [*bound_errors, *safety.errors, *declaration_errors],
            key=lambda item: (
                str(item.get("assembly") or "").casefold(),
                str(item["code"]),
                str(item["detail"]),
            ),
        )
    )
    refusal = _SAFETY_TO_HEADER_REFUSAL.get(safety.refusal_code or "")
    if bound_errors:
        refusal = HEADER_REFUSAL_INPUT
    elif refusal is None and declaration_errors:
        refusal = HEADER_REFUSAL_METADATA
    if refusal is not None:
        return HeaderPreviewResult(
            safety.assembly_set_sha256,
            refusal,
            safety,
            None,
            (),
            (),
            {},
            errors,
        )
    header, records, findings, coverage = _render(declarations, safety)
    return HeaderPreviewResult(
        safety.assembly_set_sha256,
        None,
        safety,
        header,
        records,
        findings,
        coverage,
        errors,
    )


def preview_assembly_paths(paths: Iterable[str | Path]) -> HeaderPreviewResult:
    inputs, errors = _read_paths(paths)
    if errors:
        safety = analyze_assembly_set(())
        return HeaderPreviewResult(
            safety.assembly_set_sha256,
            HEADER_REFUSAL_INPUT,
            safety,
            None,
            (),
            (),
            {},
            tuple(errors),
        )
    return preview_assembly_set(inputs)


def diff_assembly_sets(
    baseline: Iterable[AssemblyInput], upgrade: Iterable[AssemblyInput]
) -> HeaderDiffResult:
    before = preview_assembly_set(baseline)
    after = preview_assembly_set(upgrade)
    return _diff(before, after)


def diff_assembly_paths(
    baseline: Iterable[str | Path], upgrade: Iterable[str | Path]
) -> HeaderDiffResult:
    return _diff(preview_assembly_paths(baseline), preview_assembly_paths(upgrade))


def _diff(
    before: HeaderPreviewResult, after: HeaderPreviewResult
) -> HeaderDiffResult:
    if not before.success or not after.success:
        errors = [
            {
                "side": side,
                "code": result.refusal_code,
                "detail": "a header diff needs a complete preview of both sets",
            }
            for side, result in (("baseline", before), ("upgrade", after))
            if not result.success
        ]
        return HeaderDiffResult(
            before, after, HEADER_REFUSAL_DIFF_INPUT, (), {}, {}, tuple(errors)
        )
    header_diff = tuple(
        unified_diff(
            (before.header or "").splitlines(),
            (after.header or "").splitlines(),
            fromfile="baseline",
            tofile="upgrade",
            lineterm="",
            n=3,
        )
    )
    return HeaderDiffResult(
        before,
        after,
        None,
        header_diff,
        _semantic_diff(before, after),
        _finding_diff(before, after),
        (),
    )


def _read_paths(
    paths: Iterable[str | Path],
) -> tuple[list[AssemblyInput], list[dict[str, Any]]]:
    inputs: list[AssemblyInput] = []
    errors: list[dict[str, Any]] = []
    for raw in paths:
        path = Path(raw).expanduser().absolute()
        label = path.name or "<unnamed>"
        try:
            if path.is_symlink() or not path.is_file():
                raise OSError("input is not a regular non-symlink file")
            before = path.stat()
            payload = path.read_bytes()
            after = path.stat()
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
            ):
                raise OSError("input changed while it was read")
        except OSError as exc:
            # OS error text can include a host path; expose only the reason.
            detail = exc.strerror if exc.strerror else str(exc)
            errors.append(
                {"assembly": label, "code": "unreadable_assembly", "detail": detail}
            )
            continue
        inputs.append(AssemblyInput(label, payload))
    return inputs, errors


def _emulation_block() -> dict[str, Any]:
    return {
        "model": EMULATION_MODEL,
        "kind": "emulated",
        "claim": (
            "emulated SIMPL+ declarations derived from ECMA-335 metadata; not "
            "vendor SPlusCC output and not claimed byte-identical to it"
        ),
        "conventions": list(_CONVENTIONS),
        "unproven": list(_UNPROVEN),
    }


def _side_summary(result: HeaderPreviewResult) -> dict[str, Any]:
    return {
        "assembly_set_sha256": result.assembly_set_sha256,
        "header_sha256": result.header_sha256,
        "refusal_code": result.refusal_code,
        "safe": result.safety.safe,
        "safety_refusal_code": result.safety.refusal_code,
        "assemblies": [
            {"file": item.get("file"), "sha256": item.get("sha256")}
            for item in result.safety.assemblies
        ],
    }


def _finding_index(
    safety: AssemblySafetyResult,
) -> tuple[dict[tuple[str, str], list[dict[str, Any]]], dict[tuple[str, str, str], list[dict[str, Any]]]]:
    by_type: dict[tuple[str, str], list[dict[str, Any]]] = {}
    by_member: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for index, group in enumerate(safety.collisions, start=1):
        for participant in group["types"]:
            record = {
                "id": f"collision-{index}",
                "rule": "type_name_collision",
                "refusal_code": REFUSAL_UNSAFE,
                "simple_name_casefold": group["simple_name_casefold"],
                "reason": _COLLISION_REASON,
                "participants": [
                    {
                        "assembly": item["assembly"],
                        "full_name": item["full_name"],
                        "visibility": item["visibility"],
                    }
                    for item in group["types"]
                ],
            }
            by_type.setdefault(
                (participant["assembly"], participant["full_name"]), []
            ).append(record)
    for index, item in enumerate(safety.hierarchical_static_fields, start=1):
        record = {
            "id": f"hierarchical-static-field-{index}",
            "rule": "hierarchical_static_field",
            "refusal_code": REFUSAL_UNSAFE,
            "reason": _HIERARCHICAL_REASON,
            "declaring_type": item["declaring_type"]["full_name"],
            "member": item["member"]["name"],
            "metadata_token": item["member"]["metadata_token"],
            "referenced_type": item["referenced_type"]["full_name"],
            "referenced_namespace": item["referenced_type"]["namespace"],
        }
        by_member.setdefault(
            (
                item["assembly"],
                item["declaring_type"]["full_name"],
                item["member"]["name"],
            ),
            [],
        ).append(record)
    return by_type, by_member


def _function_spelling(returns: dict[str, Any]) -> tuple[str | None, str | None]:
    if returns["void"]:
        return "FUNCTION", None
    if not returns["representable"]:
        return None, returns["reason"]
    if returns["array_depth"]:
        return None, "SIMPL+ functions do not return an array"
    return f"{returns['simplplus_type']}_FUNCTION", None


def _unsupported_type_reason(declared: dict[str, Any]) -> str | None:
    if declared["kind"] == "delegate":
        return "delegate types are outside the emulated SIMPL+ surface"
    if "`" in declared["name"]:
        return "generic types, open or instantiated, are outside the emulated SIMPL+ surface"
    return None


def _render(
    declarations: Sequence[Any], safety: AssemblySafetyResult
) -> tuple[str, tuple[dict[str, Any], ...], tuple[dict[str, Any], ...], dict[str, Any]]:
    by_type, by_member = _finding_index(safety)
    lines: list[str] = []
    records: list[dict[str, Any]] = []
    findings: dict[str, dict[str, Any]] = {}
    counts = {
        "type_count": 0,
        "field_count": 0,
        "method_count": 0,
        "unsupported_member_count": 0,
        "unsupported_type_count": 0,
    }
    omitted = {"property_rows": 0, "event_rows": 0, "special_name_methods": 0}
    for item in declarations:
        for key in omitted:
            omitted[key] += int(item.omitted[key])
    # Count before writing the banner so its total agrees with the coverage report.
    omitted["delegate_types"] = 0
    omitted["generic_types"] = 0
    for item in declarations:
        for declared in item.types:
            reason = _unsupported_type_reason(declared)
            if reason is None:
                continue
            if declared["kind"] == "delegate":
                omitted["delegate_types"] += 1
            else:
                omitted["generic_types"] += 1

    def emit(text: str = "") -> int:
        lines.append(text)
        return len(lines)

    emit("// SIMPL+ header preview (emulated) -- " + PREVIEW_SCHEMA)
    emit("// " + _emulation_block()["claim"])
    emit(f"// assembly set sha256: {safety.assembly_set_sha256}")
    for row in safety.assemblies:
        emit(f"//   {row['file']} sha256 {row['sha256']} ({row.get('display_name', '')})")
    if safety.safe:
        emit("// assembly safety: clean; packaging is not refused by these rules")
    else:
        emit(
            f"// assembly safety: {safety.refusal_code}; packaging would be refused "
            f"({len(safety.collisions)} name collision group(s), "
            f"{len(safety.hierarchical_static_fields)} hierarchical static field(s))"
        )
    emit(
        "// not rendered: "
        f"{omitted['property_rows']} property row(s), "
        f"{omitted['event_rows']} event row(s), "
        f"{omitted['special_name_methods']} special-name method(s), "
        f"{omitted['delegate_types']} delegate type(s), "
        f"{omitted['generic_types']} generic type(s)"
    )
    for convention in _CONVENTIONS:
        emit(f"// convention: {convention}")

    for item in declarations:
        emit()
        emit(f"/* {item.assembly['display_name']} */")
        namespaces: dict[str, list[dict[str, Any]]] = {}
        for declared in item.types:
            namespaces.setdefault(declared["namespace"], []).append(declared)
        for namespace in sorted(namespaces, key=lambda value: (value.casefold(), value)):
            emit()
            if namespace:
                emit(f"namespace {namespace};")
            else:
                emit("// global namespace")
            emit("    // class declarations")
            for declared in namespaces[namespace]:
                if _unsupported_type_reason(declared) is not None:
                    continue
                emit(f"    class {declared['name']};")
        for declared in item.types:
            counts["type_count"] += 1
            emit()
            type_findings = by_type.get(
                (declared["assembly"], declared["full_name"]), []
            )
            for record in type_findings:
                emit(
                    f"// SAFETY {record['refusal_code']} {record['rule']}: "
                    f"{declared['full_name']} collides on the simple name "
                    f"'{record['simple_name_casefold']}' with "
                    + ", ".join(
                        participant["full_name"]
                        for participant in record["participants"]
                        if participant["full_name"] != declared["full_name"]
                        or participant["assembly"] != declared["assembly"]
                    )
                )
                emit(f"//        reason: {record['reason']}")
            members: list[dict[str, Any]] = []
            unsupported_reason = _unsupported_type_reason(declared)
            if unsupported_reason is not None:
                counts["unsupported_type_count"] += 1
                head = emit(
                    f"// unsupported: type {declared['name']} -- {unsupported_reason}"
                    f"    // {declared['full_name']} ({declared['visibility']} "
                    f"{declared['kind']})"
                )
                for declared_field in declared["fields"]:
                    counts["unsupported_member_count"] += 1
                    member_findings = by_member.get(
                        (
                            declared["assembly"],
                            declared["full_name"],
                            declared_field["name"],
                        ),
                        [],
                    )
                    for record in member_findings:
                        stored = findings.setdefault(record["id"], dict(record))
                        stored.setdefault("declarations", [])
                        stored["declarations"].append(
                            {
                                "assembly": declared["assembly"],
                                "full_name": (
                                    f"{declared['full_name']}.{record['member']}"
                                ),
                                "header_line": head,
                            }
                        )
                for method in declared["methods"]:
                    if method["special_name"]:
                        continue
                    counts["unsupported_member_count"] += 1
            else:
                head = emit(
                    f"class {declared['name']}"
                    f"    // {declared['full_name']} ({declared['visibility']} "
                    f"{declared['kind']})"
                )
                emit("{")
                emit("    // class functions")
                for method in declared["methods"]:
                    if method["special_name"]:
                        continue
                    counts["method_count"] += 1
                    members.append(
                        _emit_method(emit, declared, method, counts)
                    )
                emit("    // class variables")
                for declared_field in declared["fields"]:
                    counts["field_count"] += 1
                    members.append(
                        _emit_field(
                            emit, declared, declared_field, counts, by_member, findings
                        )
                    )
                emit("}")
            for record in type_findings:
                stored = findings.setdefault(record["id"], dict(record))
                stored.setdefault("declarations", [])
                stored["declarations"].append(
                    {
                        "assembly": declared["assembly"],
                        "full_name": declared["full_name"],
                        "header_line": head,
                    }
                )
            records.append(
                {
                    "assembly": declared["assembly"],
                    "assembly_name": declared["assembly_name"],
                    "assembly_file": declared["assembly_file"],
                    "namespace": declared["namespace"],
                    "full_name": declared["full_name"],
                    "kind": declared["kind"],
                    "visibility": declared["visibility"],
                    "metadata_token": declared["metadata_token"],
                    "header_line": head,
                    "finding_ids": [record["id"] for record in type_findings],
                    "members": members,
                }
            )
    coverage = {
        "rendered_member_kinds": ["field", "method"],
        "not_rendered": dict(omitted),
        **counts,
    }
    ordered = tuple(
        sorted(
            findings.values(),
            key=lambda item: (str(item["rule"]), str(item["id"])),
        )
    )
    return "\n".join(lines) + "\n", tuple(records), ordered, coverage


def _emit_method(
    emit: Any,
    declared: dict[str, Any],
    method: dict[str, Any],
    counts: dict[str, int],
) -> dict[str, Any]:
    spelling, reason = _function_spelling(method["returns"])
    parameters = []
    for parameter in method["parameters"]:
        if not parameter["representable"]:
            reason = reason or parameter["reason"]
            break
        parameters.append(_parameter_spelling(parameter))
    else:
        if spelling is not None:
            comment = _trailing_comment(method["static"], method["returns"])
            text = (
                f"    {spelling} {method['name']} "
                f"( {', '.join(parameters)} );{comment}"
                if parameters
                else f"    {spelling} {method['name']} ();{comment}"
            )
            line = emit(text)
            return {
                "kind": "method",
                "key": _method_key(method),
                "name": method["name"],
                "metadata_token": method["metadata_token"],
                "static": method["static"],
                "access": method["access"],
                "rendered": True,
                "declaration": text.strip(),
                "header_line": line,
                "reason": None,
                "finding_ids": [],
            }
    counts["unsupported_member_count"] += 1
    text = f"    // unsupported: method {method['name']} -- {reason}"
    line = emit(text)
    return {
        "kind": "method",
        "key": _method_key(method),
        "name": method["name"],
        "metadata_token": method["metadata_token"],
        "static": method["static"],
        "access": method["access"],
        "rendered": False,
        "declaration": None,
        "header_line": line,
        "reason": reason,
        "finding_ids": [],
    }


def _emit_field(
    emit: Any,
    declared: dict[str, Any],
    declared_field: dict[str, Any],
    counts: dict[str, int],
    by_member: dict[tuple[str, str, str], list[dict[str, Any]]],
    findings: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    member_findings = by_member.get(
        (declared["assembly"], declared["full_name"], declared_field["name"]), []
    )
    for record in member_findings:
        emit(
            f"    // SAFETY {record['refusal_code']} {record['rule']}: static "
            f"{declared['full_name']}.{record['member']} references "
            f"{record['referenced_type']} in hierarchical namespace "
            f"{record['referenced_namespace']}"
        )
        emit(f"    //        reason: {record['reason']}")
    shape = declared_field["declared_type"]
    if shape["representable"] and shape["simplplus_type"]:
        comment = _trailing_comment(declared_field["static"], shape)
        text = f"    {shape['simplplus_type']} {declared_field['name']};{comment}"
        rendered = True
        reason = None
    else:
        counts["unsupported_member_count"] += 1
        text = (
            f"    // unsupported: variable {declared_field['name']} -- "
            f"{shape['reason']}"
        )
        rendered = False
        reason = shape["reason"]
    line = emit(text)
    for record in member_findings:
        stored = findings.setdefault(record["id"], dict(record))
        stored.setdefault("declarations", [])
        stored["declarations"].append(
            {
                "assembly": declared["assembly"],
                "full_name": f"{declared['full_name']}.{record['member']}",
                "header_line": line,
            }
        )
    return {
        "kind": "field",
        "key": f"field:{declared_field['name']}:{_shape_key(shape)}",
        "name": declared_field["name"],
        "metadata_token": declared_field["metadata_token"],
        "static": declared_field["static"],
        "access": declared_field["access"],
        "rendered": rendered,
        "declaration": text.strip() if rendered else None,
        "header_line": line,
        "reason": reason,
        "finding_ids": [record["id"] for record in member_findings],
    }


def _trailing_comment(is_static: bool, shape: dict[str, Any]) -> str:
    """Keep full type names in the header to distinguish handles that share a SIMPL+ name."""

    parts = []
    if is_static:
        parts.append("static")
    if shape.get("handle") and shape.get("type"):
        parts.append(str(shape["type"]["full_name"]))
    return f"    // {'; '.join(parts)}" if parts else ""


def _parameter_spelling(shape: dict[str, Any]) -> str:
    """A block comment disambiguates handle types without hiding later parameters on the same line."""

    text = str(shape["simplplus_type"])
    if shape.get("handle") and shape.get("type"):
        text += f" /* {shape['type']['full_name']} */"
    return text


def _shape_key(shape: dict[str, Any]) -> str:
    if shape["void"]:
        return "void"
    named = shape["type"]["full_name"] if shape["type"] else "<unnamed>"
    if shape.get("generic_instantiated"):
        named += "<" + ",".join(shape.get("generic_arguments") or ()) + ">"
    for rank in shape.get("array_ranks") or ():
        named += "[" + ("," * (rank - 1)) + "]"
    if shape.get("pointer"):
        named += "*"
    if shape["by_ref"]:
        named += "&"
    return named


def _method_key(method: dict[str, Any]) -> str:
    parameters = ",".join(_shape_key(item) for item in method["parameters"])
    return f"method:{method['name']}({parameters})"


def _member_state(member: dict[str, Any]) -> dict[str, Any]:
    return {
        "rendered": member["rendered"],
        "declaration": member["declaration"],
        "reason": member["reason"],
        "static": member["static"],
        "access": member["access"],
    }


def _type_index(result: HeaderPreviewResult) -> dict[tuple[str, str], dict[str, Any]]:
    return {
        (str(item["assembly_name"]), str(item["full_name"])): item
        for item in result.declarations
    }


def _assembly_index(result: HeaderPreviewResult) -> dict[str, dict[str, Any]]:
    return {
        str(item.get("name")): item
        for item in result.safety.assemblies
        if item.get("name")
    }


def _finding_key(item: dict[str, Any]) -> tuple[str, ...]:
    if item["rule"] == "type_name_collision":
        return (
            item["rule"],
            str(item["simple_name_casefold"]),
            *sorted(str(value["full_name"]) for value in item["participants"]),
        )
    return (
        item["rule"],
        str(item["declaring_type"]),
        str(item["member"]),
        str(item["referenced_type"]),
    )


def _semantic_diff(
    before: HeaderPreviewResult, after: HeaderPreviewResult
) -> dict[str, Any]:
    baseline_assemblies = _assembly_index(before)
    upgrade_assemblies = _assembly_index(after)
    version_changed = []
    content_changed = []
    for name in sorted(set(baseline_assemblies) & set(upgrade_assemblies)):
        left = baseline_assemblies[name]
        right = upgrade_assemblies[name]
        if left.get("version") != right.get("version"):
            version_changed.append(
                {
                    "name": name,
                    "baseline_version": left.get("version"),
                    "upgrade_version": right.get("version"),
                }
            )
        if left.get("sha256") != right.get("sha256"):
            content_changed.append(
                {
                    "name": name,
                    "baseline_sha256": left.get("sha256"),
                    "upgrade_sha256": right.get("sha256"),
                }
            )
    baseline_types = _type_index(before)
    upgrade_types = _type_index(after)
    added = [
        {"assembly": key[0], "full_name": key[1]}
        for key in sorted(set(upgrade_types) - set(baseline_types))
    ]
    removed = [
        {"assembly": key[0], "full_name": key[1]}
        for key in sorted(set(baseline_types) - set(upgrade_types))
    ]
    changed = []
    for key in sorted(set(baseline_types) & set(upgrade_types)):
        left = baseline_types[key]
        right = upgrade_types[key]
        left_members = {str(item["key"]): item for item in left["members"]}
        right_members = {str(item["key"]): item for item in right["members"]}
        members_added = sorted(set(right_members) - set(left_members))
        members_removed = sorted(set(left_members) - set(right_members))
        members_changed = [
            {
                "member": name,
                "baseline": _member_state(left_members[name]),
                "upgrade": _member_state(right_members[name]),
            }
            for name in sorted(set(left_members) & set(right_members))
            if _member_state(left_members[name]) != _member_state(right_members[name])
        ]
        attributes_changed = {
            attribute: {
                "baseline": left[attribute],
                "upgrade": right[attribute],
            }
            for attribute in ("kind", "visibility", "namespace")
            if left[attribute] != right[attribute]
        }
        if members_added or members_removed or members_changed or attributes_changed:
            changed.append(
                {
                    "assembly": key[0],
                    "full_name": key[1],
                    "members_added": members_added,
                    "members_removed": members_removed,
                    "members_changed": members_changed,
                    "attributes_changed": attributes_changed,
                }
            )
    return {
        "assemblies": {
            "added": sorted(set(upgrade_assemblies) - set(baseline_assemblies)),
            "removed": sorted(set(baseline_assemblies) - set(upgrade_assemblies)),
            "version_changed": version_changed,
            "content_changed": content_changed,
        },
        "types": {"added": added, "removed": removed, "changed": changed},
        "counts": {
            "types_added": len(added),
            "types_removed": len(removed),
            "types_changed": len(changed),
        },
    }


def _finding_diff(
    before: HeaderPreviewResult, after: HeaderPreviewResult
) -> dict[str, Any]:
    baseline = {_finding_key(item): item for item in before.findings}
    upgrade = {_finding_key(item): item for item in after.findings}
    introduced = [upgrade[key] for key in sorted(set(upgrade) - set(baseline))]
    resolved = [baseline[key] for key in sorted(set(baseline) - set(upgrade))]
    unchanged = sorted(set(baseline) & set(upgrade))
    return {
        "introduced": [dict(item) for item in introduced],
        "resolved": [dict(item) for item in resolved],
        "unchanged_count": len(unchanged),
        "counts": {
            "introduced": len(introduced),
            "resolved": len(resolved),
            "baseline_total": len(baseline),
            "upgrade_total": len(upgrade),
        },
    }


def _verdict(before: HeaderPreviewResult, after: HeaderPreviewResult) -> str:
    if before.safety.safe and not after.safety.safe:
        return "safety-regression"
    if not before.safety.safe and after.safety.safe:
        return "safety-repair"
    if before.header_sha256 == after.header_sha256:
        return "unchanged"
    return "changed"
