"""Compare the source-bound driver commands to the reference LPZ's device-map ordinals."""

from io import BytesIO
import struct
import zipfile

from simplwin_artifact.diff import _parse_bin, load_lpz
from simplwin_artifact.ir_bindings import IrBindingError, port_ordinals, verify_ir_bindings
from simplwin_artifact.ir_completeness import _check_boot, parse_ird_records
from .ir_inputs import IrInputError


def check_reference(source, resolved, path):
    resolved.validate(source)
    try:
        return _check(resolved.expectation, load_lpz(path))
    except IrInputError:
        raise
    except (OSError, ValueError, zipfile.BadZipFile, struct.error) as exc:
        raise IrInputError(str(exc), code="IR-REFERENCE-DEFECT") from exc


def _check(expectation, snapshot):
    members = snapshot.entries

    def single(suffix, optional=False):
        rows = [e.data for e in members if e.name.casefold().endswith(suffix) and "/" not in e.name]
        if optional and not rows:
            return None
        if len(rows) != 1:
            raise IrInputError(f"reference needs one {suffix} member", code="IR-REFERENCE-DEFECT")
        return rows[0]

    resource = single(".ird", optional=True)
    if not resource and expectation.commands:
        raise IrInputError("reference omits the wired program's IRD", code="IR-REFERENCE-DEFECT")
    codes = parse_ird_records(resource) if resource is not None else ()
    if resource is not None:
        resource_name = next(e.name for e in members if e.name.casefold().endswith(".ird") and "/" not in e.name)
        _check_boot(single("boot.bt"), resource_name, len(codes))
    image = _parse_bin(single(".bin"))
    mapping = {}
    data = single(".cdm")
    if len(data) % 8:
        raise IrInputError("reference has an incomplete device map", code="IR-REFERENCE-DEFECT")
    for handle, index in struct.iter_unpack("<II", data):
        if handle in expectation.active_symbols:
            if handle in mapping or index in mapping.values() or index >= len(image):
                raise IrInputError("ambiguous IR device map", code="IR-REFERENCE-DEFECT")
            mapping[handle] = index
    if set(mapping) != set(expectation.active_symbols):
        raise IrInputError("device map lacks a declared IR port", code="IR-REFERENCE-DEFECT")
    used = set()
    for handle, index in mapping.items():
        try:
            indices = port_ordinals(image[index])
        except IrBindingError as exc:
            raise IrInputError(f"H{handle}: {exc}", code="IR-REFERENCE-DEFECT") from exc
        wanted = [c.payload for c in expectation.commands if c.symbol_handle == handle]
        if any(i >= len(codes) for i in indices) or [codes[i] for i in indices] != wanted:
            raise IrInputError(f"H{handle} has missing or different ordered IR commands", code="IR-REFERENCE-DEFECT")
        used.update(indices)
    mapped = set(mapping.values())
    for record in image:
        if record.kind in (-202, -319) and record.index not in mapped:
            try:
                extra = port_ordinals(record)
            except IrBindingError:
                continue
            if extra:
                raise IrInputError("reference has an unexplained active IR port", code="IR-REFERENCE-DEFECT")
    if used != set(range(len(codes))) or len(set(codes)) != len(codes):
        raise IrInputError("reference IRD contains unexplained or repeated commands", code="IR-REFERENCE-DEFECT")
    return {"tier": "V4", "reference_sha256": snapshot.sha256, "basis": "ordered per-device CDM/BIN/IRD comparison",
            "ports": len(mapping), "extended_ports": [h for h, i in mapping.items() if image[i].kind == -319],
            "distinct_codes": len(codes), "physical_emission_verified": False}


def verify_native_package(stem, artifacts, expectation):
    try:
        with zipfile.ZipFile(BytesIO(artifacts[stem + ".lpz"])) as archive:
            name = stem + ".ird"
            codes = parse_ird_records(archive.read(name)) if name in archive.namelist() else ()
            _check_boot(archive.read("boot.bt"), name if codes else None, len(codes))
            return verify_ir_bindings(expectation, compiled_bin=archive.read(stem + ".bin"), commands=codes,
                                      device_map=archive.read(stem + ".cdm"), signal_table=artifacts[stem + ".sig"])
    except (KeyError, zipfile.BadZipFile) as exc:
        raise IrInputError(f"incomplete native binding artifacts: {exc}", code="IR-BINDING-ARTIFACT-MISSING") from exc
