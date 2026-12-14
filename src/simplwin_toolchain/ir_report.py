from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import zipfile
from io import BytesIO

from smw_parser.parse_smw import RawDocument
from simpl_compiler.table_route.ir_drivers import InfraredData
from .ir_inputs import IrInputError, MAX_ARCHIVE_BYTES, MAX_DRIVER_BYTES, _flat_name, _json_pairs, _read, read_driver


def profile(path):
    if path is None:
        return {}, None
    raw = _read(Path(path), 64 * 1024)
    value = json.loads(raw, object_pairs_hook=_json_pairs)
    if (not isinstance(value, dict) or value.keys() - {"UserDB", "CopyIR", "CopyUMC", "CopyUSP", "CrestronDBPath", "stock_archive_sha256"}
            or any(type(v) is not bool for k, v in value.items() if k.startswith("Copy"))
            or any(not isinstance(value[k], str) or not Path(value[k]).is_absolute() for k in ("UserDB", "CrestronDBPath") if k in value)
            or ("stock_archive_sha256" in value and (not isinstance(value["stock_archive_sha256"], str)
                or not re.fullmatch("[0-9a-f]{64}", value["stock_archive_sha256"])))):
        raise IrInputError("invalid IR profile fields, search directory, CopyIR setting or archive digest")
    return value, sha256(raw).hexdigest()


def profile_stock(settings, archive, roots):
    root = settings.get("CrestronDBPath")
    if root:
        directory = Path(root).resolve(strict=True)
        if not directory.is_dir():
            raise IrInputError("CrestronDBPath must select an installed directory")
        matches = [p for p in directory.iterdir() if p.name.casefold() == "cresirdb.zip"]
        if matches:
            stock, *others = sorted(matches, key=lambda p: p.name)
            if archive:
                others.append(Path(archive).resolve())
            info = stock.lstat()
            if any(not p.exists() or not os.path.samestat(info, p.lstat()) for p in others):
                raise IrInputError("stock archive selection conflicts with the profile")
            archive = stock
        roots = [directory, *roots]
    if settings.get("stock_archive_sha256"):
        if not archive:
            raise IrInputError("stock archive differs from the machine profile", code="VL-IR-INPUT-DRIFT")
    return archive, roots


def driver_bytes(path):
    name, sep, member = str(path).partition("!")
    if not sep:
        return _read(Path(name), MAX_DRIVER_BYTES)
    member = _flat_name(member)
    with zipfile.ZipFile(BytesIO(_read(Path(name), MAX_ARCHIVE_BYTES))) as archive:
        rows = [i for i in archive.infolist() if i.filename.casefold() == member.casefold()]
        if (len(rows) != 1 or rows[0].flag_bits & 1 or rows[0].file_size > MAX_DRIVER_BYTES
                or (rows[0].external_attr >> 16) & 0o170000 == 0o120000):
            raise IrInputError(f"missing, ambiguous or invalid driver member: {member}")
        return archive.read(rows[0])


def inspect_driver(data, library=None):
    driver = read_driver(data)
    match = library.command_match(driver) if library else None
    functions = []
    for tag, name in zip(driver.functions, driver.names):
        code = driver.codes.get(tag, b"")
        functions.append({"tag": tag, "name": name.partition(b"\0")[0].decode("latin-1"),
                          "code_bytes": len(code), "encoding": code[2] if len(code) >= 3 else None,
                          "sha256": sha256(code).hexdigest() if code else None})
    return {"schema_version": "simplwin.ir-inspection/v1", "bytes": len(data), "sha256": sha256(data).hexdigest(),
            "content_sha256": driver.content_digest, "functions": functions,
            "headers": {f"F{tag - 240:X}": raw.decode("latin-1") if tag != 246 else list(raw)
                        for tag, raw in driver.headers if 241 <= tag <= 247},
            "header_counts": {f"{tag:02X}": n for tag, n in Counter(t for t, _ in driver.headers).items()},
            "directory": [{"tag": entry & 255, "flags": entry >> 8} for entry in driver.directory],
            "findings": list(driver.findings), "known_copy": match.logical_path if match else None,
            "known_cids": library.control_ids(Path(match.logical_path).name, match) if match else None,
            "known_file_equal": sha256(data).hexdigest() == match.sha256 if match else None}


def resolution(source, resolved):
    document = RawDocument.parse_bytes(source)
    db = {b.get("DvH"): b for b in document.of_type("Db")}
    devices = {b.get("H"): b for b in document.of_type("Dv")}
    assets = {a.filename.casefold(): a for a in resolved.lock.assets}
    rows = []
    total = InfraredData()
    for symbol in document.of_type("Sm"):
        if symbol.get("SmC") != "107":
            continue
        handle = int(symbol.get("H"))
        device = symbol.get("DvH")
        declaration = db[device]
        asset = assets[declaration.get("DrF").casefold()]
        notices = resolved.observations["assets"][asset.filename.casefold()]
        findings = list(notices["findings"])
        reference = resolved.observations.get("reference") or {}
        if handle in reference.get("extended_ports", ()):
            findings.append({"code": "IR-BINDING-PROFILE-UNSUPPORTED", "record_kind": -319})
        counts = {k: int(symbol.get(k)) for k in ("mP", "mI", "n1I")}
        indexed = [k for k, _ in symbol.pairs if re.fullmatch(r"[PI][1-9][0-9]*", k)]
        extras = [k for k in indexed if int(k[1:]) > counts["m" + k[0]]]
        if extras:
            findings.append({"code": "IR-SYMBOL-EXTRA-KEYS", "ignored": extras})
        leaf = devices.get(device)
        container = devices.get(leaf.get("PrH")) if leaf else None
        if leaf and container and leaf.get("Ad") != container.get("Ad"):
            findings.append({"code": "IR-PORT-ADDRESS-CONFLICT", "device_address": leaf.get("Ad"),
                             "container_address": container.get("Ad")})
        wired = [c for c in resolved.expectation.commands if c.symbol_handle == handle]
        if not wired and handle in resolved.expectation.active_symbols:
            findings.append({"code": "IR-UNWIRED-DEVICE"})
        if asset.provenance["verification"]["tier"] == "unverified":
            findings.append({"code": "IR-IDENTITY-UNVERIFIED"})
        for command in wired:
            total.index(command.payload)
        rows.append({**asset.to_dict(), "source": notices["source"], "handle": handle, "device": device,
                     "device_name": devices[device].get("Nm") if device in devices else None, "cid": declaration.get("CID"),
                     "shape": counts, "stored": dict(Counter(k[0] for k in indexed)),
                     "wired": [c.to_dict() for c in wired], "distinct_codes": len({c.payload for c in wired}),
                     "findings": findings})
    return {"schema_version": "simplwin.ir-resolution/v1", "source_sha256": resolved.lock.source_sha256,
            "devices": rows, "roots": resolved.observations["roots"], "expected_num_ir_data": len(total.codes),
            "expected_ird_bytes": len(total.resource()), "lock_sha256": resolved.lock.digest}


def refusal_findings(result):
    detail = str(result.get("detail") or result.get("cause") or result.get("message") or result.get("reason") or "")
    if result.get("missing_modules"):
        detail = "Missing modules: " + ", ".join(result["missing_modules"])
    codes = re.findall(r"\b(?:VL-IR|IR|VA-IR)-[A-Z][A-Z0-9-]+", detail)
    if not codes:
        codes = [result.get("code") or result.get("error") or "IR-INPUT-INVALID"]
    rows = [{"code": code, "cause": detail, "explanation": remedy(code)} for code in dict.fromkeys(codes)]
    for item in result.get("findings", ()):
        if isinstance(item, dict):
            rows.extend(refusal_findings(item))
    return rows


def remedy(code):
    return {
        "module-missing": "Supply the named user modules or select the installation containing the named stock modules.",
        "ADOPT-USER-MODULE-MISSING": "Select a locked installation containing the named stock modules or supply the named user modules.",
        "VL-IR-INPUT-NOT-FOUND": "Supply the declared stock tables, project archive or --user-db directory.",
        "VL-IR-INPUT-AMBIGUOUS": "Identify the intended copy and supply one unambiguous set of roots.",
        "IR-DRIVER-MALFORMED": "Replace the named driver with a complete copy from your installation.",
        "IR-WIRED-FUNCTION-MISSING": "Rebind the named pin to a function with usable code.",
        "IR-CATALOG-CID-MISMATCH": "Compare the declared CID and filename against the locked control-entry catalog.",
        "IR-SYMBOL-SHAPE-UNSUPPORTED": "Inspect the declared input counts and rebind the symbol with simplwin ir normalize.",
        "IR-SYMBOL-EXTRA-KEYS": "The IDE reads only the declared counts. Check the pin mapping before normalizing.",
        "IR-DRIVER-ORIGIN-FLIPPED": "The IDE uses the only available copy in the other folder.",
        "IR-DRIVER-DUPLICATE": "The copies are byte-identical. The declared folder wins.",
        "IR-DRIVER-VENDOR-TOLERATED": "The driver metadata has a vendor-tolerated form.",
        "IR-UNWIRED-DEVICE": "The device contributes no IRD records.",
        "IR-IDENTITY-UNVERIFIED": "Adoption still goes ahead and checks the driver against the installation's catalog; "
                                  "if the build then refuses it as unverified, supply a paired library or a complete stock "
                                  "reference and adopt the program again.",
        "IR-BINDING-PROFILE-UNSUPPORTED": "Extended IR ports require per-command metadata whose native encoding is unverified.",
        "IR-PORT-ADDRESS-CONFLICT": "The declared device and its container disagree on the port address. Confirm the intended port in the IDE.",
        "IR-REFERENCE-DEFECT": "Supply a reference containing the compiled IR resource and its device bindings.",
    }.get(code, "Inspect the named source declaration and the driver with simplwin ir inspect.")
