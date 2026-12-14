"""Index the installed generation's Programming/iodev.tio device and Programming/symlib.tio symbol definitions."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence, TypeVar

from simplwin_fsio import publish_new


NAME_INDEX_SCHEMA = "simplwin.device-name-index/v1"
CUES_DIFF_SCHEMA = "simplwin.device-cues-diff/v1"
CUES_PROMOTION_SCHEMA = "simplwin.device-cues-promotion/v1"
LOOKUP_SCHEMA = "simplwin.device-lookup/v1"
REFRESH_SCHEMA = "simplwin.device-generation-refresh/v1"

NAME_INDEX_ASSET = "crestron/device-name-index"
CUES_CANDIDATE_ASSET = "crestron/device-cues-candidate"
CUES_DIFF_ASSET = "crestron/device-cues-diff"
GENERATION_SNAPSHOT = "crestron/device-generation-candidates"
INSTALLER_ASSET = "crestron/control-database-installer"
DEVICE_INSTALLER_ASSET = "crestron/device-database-installer"
DATABASES_SNAPSHOT = "crestron/programming-databases"

IODEV_NAME = "iodev.tio"
SYMLIB_NAME = "symlib.tio"
MAX_TIO_BYTES = 512 * 1024 * 1024
NCW_DIR_PARTS = ("Images", "Network Config Wizard")
NCW_SUFFIX = "_130x130"

PRESENCE_ONLY_NOTE = (
    "Network Config Wizard image names cover only network-configurable models; "
    "a miss there does not show a model is absent."
)

_BLOCK = re.compile(r"\[BEGIN\]\r?\n(.*?)\[END\]", re.S)
_FIXED = re.compile(r"^Fixed\d+$")
_GENERATION = re.compile(r"^[0-9]{3}\.[0-9]{2,3}\.[0-9]{3}\.[0-9]{2}$")
_CUE_KEY = re.compile(r"^(Input|Output)(List\d+)?Cue(\d+)$")
# Only the canonical decimal spelling of a position names its signal type.
_SIG_KEY = re.compile(r"(Input|Output)(List\d+)?SigType(0|[1-9][0-9]*)")
_MAX_VARIABLE = re.compile(r"MaxVariable(Input|Output)s(List\d)?")
_PARAM_CUE = re.compile(r"ParamCue(\d+)")


class DeviceGenerationError(RuntimeError):
    """A generation tree or index is missing, malformed or ambiguous."""


_T = TypeVar("_T")
_SHARED: ContextVar[dict[tuple[str, bytes], Any] | None] = ContextVar("simplwin_shared_tables", default=None)


@contextmanager
def shared_tables() -> Iterator[None]:
    """Inside the block, each derivation of a table's bytes runs once; its callers must not mutate the result."""

    token = _SHARED.set({})
    try:
        yield
    finally:
        _SHARED.reset(token)


def shared(kind: str, data: bytes, derive: Callable[[bytes], _T]) -> _T:
    cache = _SHARED.get()
    if cache is None:
        return derive(data)
    key = (kind, data)
    if key not in cache:
        cache[key] = derive(data)
    return cache[key]


def parse_tio(data: bytes) -> list[dict[str, str]]:
    """Return every `[BEGIN]`..`[END]` block as a first-wins key/value map."""

    return shared("tio", data, _parse_tio)


def _parse_tio(data: bytes) -> list[dict[str, str]]:
    text = data.decode("cp1252", errors="replace")
    blocks: list[dict[str, str]] = []
    for match in _BLOCK.finditer(text):
        fields: dict[str, str] = {}
        for raw in match.group(1).splitlines():
            line = raw.strip()
            if not line or line.startswith(";") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            fields.setdefault(key.strip(), value.strip())
        blocks.append(fields)
    return blocks


def _read_bounded(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise DeviceGenerationError(f"not a regular file: {path.name}")
    if path.stat().st_size > MAX_TIO_BYTES:
        raise DeviceGenerationError(f"file exceeds size limit: {path.name}")
    return path.read_bytes()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _generation_paths(root: Path) -> Iterable[Path]:
    if root.is_symlink() or root.is_junction() or not root.is_dir():
        raise DeviceGenerationError("generation tree must be a regular directory")
    for path in root.rglob("*"):
        if path.is_symlink() or path.is_junction():
            raise DeviceGenerationError("generation tree contains a symlink or junction")
        yield path


def find_generation_files(root: Path) -> dict[str, Path | None]:
    root = Path(root)
    found: dict[str, Path | None] = {"iodev": None, "symlib": None, "mdb": None, "ncw": None}
    for path in sorted(_generation_paths(root)):
        lowered = path.name.casefold()
        if path.is_file():
            if lowered == IODEV_NAME and found["iodev"] is None:
                found["iodev"] = path
            elif lowered == SYMLIB_NAME and found["symlib"] is None:
                found["symlib"] = path
            elif lowered.startswith("cnctrldb") and lowered.endswith(".mdb") and found["mdb"] is None:
                found["mdb"] = path
        elif path.is_dir() and found["ncw"] is None:
            parts = tuple(part.casefold() for part in path.relative_to(root).parts[-2:])
            if parts == tuple(part.casefold() for part in NCW_DIR_PARTS):
                found["ncw"] = path
    if found["iodev"] is None or found["symlib"] is None:
        raise DeviceGenerationError(
            f"generation tree lacks {IODEV_NAME} or {SYMLIB_NAME}; "
            "it is not a Crestron Database payload"
        )
    return found


def ncw_model_names(directory: Path | None) -> list[str] | None:
    if directory is None:
        return None
    names = []
    for path in sorted(directory.iterdir()):
        if path.is_file() and path.suffix.casefold() == ".png":
            stem = path.stem
            if stem.endswith(NCW_SUFFIX):
                stem = stem[: -len(NCW_SUFFIX)]
            names.append(stem)
    return names


def mdb_current_release(mdb: Path | None, *, tool: str | None = None) -> str | None:
    if mdb is None:
        return None
    executable = tool or os.environ.get("SIMPLWIN_MDB_EXPORT") or shutil.which("mdb-export")
    if not executable:
        return None
    try:
        completed = subprocess.run(
            [executable, str(mdb), "Database Versions"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
            check=False,
            env={"PATH": os.environ.get("PATH", ""), "LD_LIBRARY_PATH": os.environ.get("LD_LIBRARY_PATH", "")},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    import csv

    rows = list(csv.DictReader(completed.stdout.decode("utf-8", "replace").splitlines()))
    current = [row["Database Version"] for row in rows if row.get("Current Release") == "1"]
    return current[-1] if current else None


_SIG_KINDS = ("digital", "analog", "serial")


def _default_kinds(list_no: int) -> tuple[str, ...]:
    return ("digital",) if list_no == 1 else (("analog",) if list_no == 2 else ("serial",))


@dataclass(frozen=True)
class SymbolRecord:
    smc: int
    name: str
    fields: Mapping[str, str]

    @cached_property
    def expandable(self) -> bool:
        if "Expand" in self.fields:
            return True
        if any("#" in value for key, value in self.fields.items() if "Cue" in key):
            return True
        for match in map(_MAX_VARIABLE.fullmatch, self.fields):
            if match is None:
                continue
            tail = match.group(2) or ""
            maximum = self.fields[match.group(0)]
            minimum = self.fields.get(f"MinVariable{match.group(1)}s{tail}")
            if maximum.isdigit() and (minimum is None or minimum != maximum):
                literal = self._cue_map(match.group(1), int(tail[4:] or 1))
                if int(maximum) > max(literal, default=0):
                    return True
        return False

    def _list_suffix(self, list_no: int) -> str:
        return "" if list_no == 1 else f"List{list_no}"

    @cached_property
    def _lists(self) -> tuple[dict[str, dict[int, str]], dict[str, dict[int, tuple[str, ...]]]]:
        """Cue names and stated non-empty signal kinds by `Input`/`Output` list, from one pass over the fields."""

        cues: dict[str, dict[int, str]] = {}
        kinds: dict[str, dict[int, tuple[str, ...]]] = {}
        for key, value in self.fields.items():
            match = _CUE_KEY.match(key)
            if match:
                cues.setdefault(match[1] + (match[2] or ""), {})[int(match[3])] = value
                continue
            match = _SIG_KEY.fullmatch(key)
            if match:
                stated = tuple(k for k in (part.strip().casefold() for part in value.split("|")) if k in _SIG_KINDS)
                if value.strip().casefold() == "any":
                    stated = _SIG_KINDS
                if stated:
                    kinds.setdefault(match[1] + (match[2] or ""), {})[int(match[3])] = stated
        return cues, kinds

    def _cue_map(self, direction: str, list_no: int) -> dict[int, str]:
        return self._lists[0].get(direction + self._list_suffix(list_no), {})

    def _declared(self, direction: str, list_no: int) -> int:
        suffix = self._list_suffix(list_no)
        names = [f"MinVariable{direction}s{suffix}", f"MaxVariable{direction}s{suffix}"]
        if list_no == 1:
            names.append(f"NumFixed{direction}s")
        if self.expandable:
            names = names[-1:] if list_no == 1 else []
        for name in names:
            raw = self.fields.get(name)
            if raw is not None and raw.isdigit():
                return int(raw)
        return 0

    def _max_variable(self, direction: str, list_no: int) -> int:
        raw = self.fields.get(f"MaxVariable{direction}s{self._list_suffix(list_no)}")
        return int(raw) if raw is not None and raw.isdigit() else 0

    def _sig_types(self, direction: str, list_no: int, index: int, previous: tuple[str, ...]) -> tuple[str, ...]:
        """`A|B` and `Any` appear in every named list."""

        return self._sig_map(direction, list_no).get(index) or previous or _default_kinds(list_no)

    def _sig_map(self, direction: str, list_no: int) -> dict[int, tuple[str, ...]]:
        return self._lists[1].get(direction + self._list_suffix(list_no), {})

    def _typed(self, direction: str) -> dict[str, list[str | None]]:
        cached = self.__dict__.setdefault("_typed_cues", {})
        if direction in cached:
            return cached[direction]
        result: dict[str, list[str | None]] = {"digital": [], "analog": [], "serial": []}
        for list_no in (1, 2, 3):
            cues = self._cue_map(direction, list_no)
            count = max(max(cues, default=0), self._declared(direction, list_no))
            stated = self._sig_map(direction, list_no)
            default = _default_kinds(list_no)
            kinds: tuple[str, ...] = ()
            position = 1
            for index in sorted(i for i in stated.keys() | cues.keys() if 1 <= i <= count):
                # Positions before index state neither a kind nor a cue.
                kinds = kinds or default
                for kind in kinds:
                    result[kind].extend([None] * (index - position))
                kinds = stated.get(index) or kinds
                for kind in kinds:
                    result[kind].append(cues.get(index))
                position = index + 1
            if position <= count:
                for kind in kinds or default:
                    result[kind].extend([None] * (count + 1 - position))
        cached[direction] = result
        return result

    def typed_cues(self, direction: str) -> dict[str, list[str | None]]:
        return {kind: list(names) for kind, names in self._typed(direction).items()}

    def shape(self) -> dict[str, Any]:
        inputs, outputs = self._typed("Input"), self._typed("Output")
        shape: dict[str, Any] = {
            "in": [len(inputs[k]) for k in ("digital", "analog", "serial")],
            "out": [len(outputs[k]) for k in ("digital", "analog", "serial")],
            "params": len([k for k in self.fields if _PARAM_CUE.fullmatch(k)])
            or int(self.fields.get("NumFixedParams", "0") or 0),
            "expandable": self.expandable,
        }
        if self.expandable:
            shape["max_variable"] = {
                "in": [self._max_variable("Input", n) for n in (1, 2, 3)],
                "out": [self._max_variable("Output", n) for n in (1, 2, 3)],
            }
        return shape

    def input_cues(self) -> dict[str, list[str | None]]:
        return self.typed_cues("Input")

    def param_cues(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for key, value in self.fields.items():
            match = _PARAM_CUE.fullmatch(key)
            if match and "UNUSED" not in value:
                out[match.group(1)] = value.split(",", 1)[0]
        return out

    def literal_entry(self) -> dict[str, Any]:
        inputs = self.input_cues()
        outputs = self.typed_cues("Output")
        return {**{f"n{k.title()}": len(v) for k, v in inputs.items()}, **inputs,
                **{k + "_out": v for k, v in outputs.items()}, "params": self.param_cues()}

    def regenerable(self) -> bool:
        if self.expandable:
            return False
        return all(name is not None for names in self._typed("Input").values() for name in names)


def load_symbols(data: bytes) -> dict[int, SymbolRecord]:
    symbols: dict[int, SymbolRecord] = {}
    for fields in parse_tio(data):
        if fields.get("ObjTp") != "Symbol" or not fields.get("Code", "").isdigit():
            continue
        code = int(fields["Code"])
        symbols.setdefault(code, SymbolRecord(code, fields.get("Name", ""), fields))
    return symbols


def _opt_int(value: str | None) -> int | None:
    return int(value) if value is not None and value.isdigit() else None


def build_name_index(
    root: Path,
    *,
    generation: str,
    device_database: str | None = None,
    installer: Mapping[str, Any] | None = None,
    device_installer: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not _GENERATION.fullmatch(generation):
        raise DeviceGenerationError("generation must look like 228.55.001.00")
    files = find_generation_files(root)
    iodev = _read_bounded(files["iodev"])  # type: ignore[arg-type]
    symlib = _read_bounded(files["symlib"])  # type: ignore[arg-type]
    blocks = parse_tio(iodev)
    symbols = load_symbols(symlib)

    referenced: set[str] = set()
    for fields in blocks:
        for key, value in fields.items():
            if _FIXED.match(key):
                referenced.add(value)
        if fields.get("ObjTp") == "Slot" and fields.get("Name"):
            referenced.add(fields["Name"])

    devices = []
    used_smcs: set[int] = set()
    for fields in blocks:
        if fields.get("ObjTp") != "IoDevice" or not fields.get("Name"):
            continue
        smc = _opt_int(fields.get("SymbolCode"))
        if smc == 0:
            smc = None
        if smc is not None:
            used_smcs.add(smc)
        name = fields["Name"]
        entry = {
            "name": name,
            "device_code": _opt_int(fields.get("Code")),
            "smc": smc,
            "firmware_name": fields.get("FirmwareName"),
            "hint": fields.get("Hint"),
            "class": fields.get("Cls"),
            "top_level": name not in referenced,
            "deprecated": "(deprecated)" in name.casefold(),
            "components": [
                fields[key]
                for key in sorted((k for k in fields if _FIXED.match(k)), key=lambda k: int(k[5:]))
            ],
        }
        devices.append(entry)
    devices.sort(key=lambda e: (e["name"].casefold(), e["device_code"] or 0))

    shapes = {}
    for smc in sorted(used_smcs):
        record = symbols.get(smc)
        if record is not None:
            shapes[str(smc)] = {"symbol_name": record.name, **record.shape()}

    ncw = ncw_model_names(files["ncw"])
    document: dict[str, Any] = {
        "schema_version": NAME_INDEX_SCHEMA,
        "generation": {
            "crestron_database": generation,
            "device_database": device_database,
            "mdb_current_release": mdb_current_release(files["mdb"]),
            "mdb_sha256": sha256_file(files["mdb"]) if files["mdb"] else None,
            "source_files": {
                IODEV_NAME: hashlib.sha256(iodev).hexdigest(),
                SYMLIB_NAME: hashlib.sha256(symlib).hexdigest(),
            },
            "installer": dict(installer) if installer else None,
            "device_database_installer": dict(device_installer) if device_installer else None,
        },
        "devices": devices,
        "symbol_shapes": shapes,
        "presence_only_indexes": {
            "network_config_wizard_images": ncw,
        },
    }
    return document


def _fold(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip()).casefold()


def _wildcard_pattern(name: str) -> re.Pattern[str] | None:
    """`DM-NVX-36xC` style family names: a lowercase x after a digit is any character."""

    if not re.search(r"(?<=\d)x(?![0-9a-z])", name):
        return None
    pieces = re.split(r"(?<=\d)x(?![0-9a-z])", name)
    return re.compile("^" + "[A-Za-z0-9]".join(re.escape(p) for p in pieces) + "$", re.I)


def _device_view(entry: Mapping[str, Any], shapes: Mapping[str, Any]) -> dict[str, Any]:
    smc = entry["smc"]
    shape = shapes.get(str(smc)) if smc is not None else None
    return {
        "name": entry["name"],
        "device_code": entry["device_code"],
        "smc": smc,
        "firmware_name": entry["firmware_name"],
        "hint": entry["hint"],
        "deprecated": entry["deprecated"],
        "pin_shape": _pin_shape(shape),
    }


def _pin_shape(shape: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if shape is None:
        return None
    din, ain, sin = shape["in"]
    dout, aout, sout = shape["out"]
    return {
        "symbol_name": shape["symbol_name"],
        "inputs": {"digital": din, "analog": ain, "serial": sin},
        "outputs": {"digital": dout, "analog": aout, "serial": sout},
        "parameters": shape["params"],
        "expandable": shape["expandable"],
        "max_variable": shape.get("max_variable"),
        "summary": _shape_summary(shape),
    }


def _shape_summary(shape: Mapping[str, Any]) -> str:
    din, ain, sin = shape["in"]
    dout, aout, sout = shape["out"]
    fixed = f"in d{din}/a{ain}/s{sin} out d{dout}/a{aout}/s{sout} params {shape['params']}"
    if not shape["expandable"]:
        return fixed
    mi, mo = shape["max_variable"]["in"], shape["max_variable"]["out"]
    return (
        f"expandable: up to in d{mi[0]}/a{mi[1]}/s{mi[2]} out d{mo[0]}/a{mo[1]}/s{mo[2]} "
        f"(literal cues in d{din}/a{ain}/s{sin} out d{dout}/a{aout}/s{sout}), params {shape['params']}"
    )


def _components(
    primary: Mapping[str, Any], devices: Sequence[Mapping[str, Any]], shapes: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """Fixed-slot sub-devices: the pins of a container device live in these symbols."""

    by_name: dict[str, Mapping[str, Any]] = {}
    for device in devices:
        by_name.setdefault(device["name"], device)
    out = []
    for name in primary.get("components") or []:
        child = by_name.get(name)
        if child is None:
            out.append({"name": name, "smc": None, "device_code": None, "pin_shape": None})
            continue
        shape = _pin_shape(shapes.get(str(child["smc"]))) if child["smc"] is not None else None
        out.append(
            {
                "name": name,
                "smc": child["smc"],
                "device_code": child["device_code"],
                "pin_shape": shape["summary"] if shape else None,
            }
        )
    return out


def lookup_model(document: Mapping[str, Any], model: str) -> dict[str, Any]:
    generation = document["generation"]["crestron_database"]
    shapes = document["symbol_shapes"]
    devices: Sequence[Mapping[str, Any]] = document["devices"]
    ncw = document["presence_only_indexes"].get("network_config_wizard_images")
    query = _fold(model)
    result: dict[str, Any] = {"model": model, "generation": generation}
    if not query:
        raise DeviceGenerationError("model must be a non-empty string")

    top = [d for d in devices if d["top_level"]]
    exact = [d for d in top if _fold(d["name"]) == query]
    related: list[dict[str, Any]] = []
    match = None

    if exact:
        match = "exact"
    else:
        firmware = [d for d in top if d["firmware_name"] and _fold(d["firmware_name"]) == query]
        if firmware:
            exact, match = firmware, "firmware-name"
    if not exact:
        family = [d for d in top for p in [_wildcard_pattern(d["name"])] if p and p.fullmatch(model.strip())]
        if family:
            exact, match = family, "family-wildcard"
    if not exact:
        prefixed = [
            d
            for d in top
            if len(d["name"]) >= 4
            and any(c.isdigit() for c in d["name"])
            and query.startswith(_fold(d["name"]) + "-")
        ]
        if prefixed:
            longest = max(len(_fold(d["name"])) for d in prefixed)
            exact = [d for d in prefixed if len(_fold(d["name"])) == longest]
            match = "sku-suffix"

    if exact:
        live = [d for d in exact if not d["deprecated"]] or exact
        primary = sorted(live, key=lambda d: (d["name"].casefold(), d["device_code"] or 0))[0]
        result.update(
            {
                "status": "present",
                "match": match,
                "matched_name": primary["name"],
                "smc": primary["smc"],
                "device_code": primary["device_code"],
                "pin_shape": _device_view(primary, shapes)["pin_shape"],
                "source_index": f"device-definitions ({IODEV_NAME}/{SYMLIB_NAME})",
                "evidence_strength": "authoritative" if match in {"exact", "firmware-name"} else "inferred",
            }
        )
        components = _components(primary, devices, shapes)
        if components:
            result["components"] = components[:40]
            result["components_total"] = len(components)
        if primary["smc"] is None:
            result["smc_note"] = (
                "the definition has no symbol code (control-system or container record)"
            )
        if match == "firmware-name":
            result["note"] = (
                f"{model.strip()} is the firmware name of the definition {primary['name']}"
            )
        if match == "family-wildcard":
            result["note"] = (
                f"{model.strip()} is not named; it falls in the definition family {primary['name']}"
            )
        if match == "sku-suffix":
            result["note"] = (
                f"{model.strip()} is not named; the definition {primary['name']} is its longest "
                "named prefix and the remainder is treated as an ordering suffix"
            )
        for other in exact:
            if other is not primary:
                related.append({"relation": f"same-{match}", **_device_view(other, shapes)})
        for other in top:
            if (
                other is not primary
                and _fold(other["name"]).startswith(_fold(primary["name"]) + " (")
                and other["deprecated"]
            ):
                related.append({"relation": "deprecated-variant", **_device_view(other, shapes)})
    else:
        ncw_hit = None
        if ncw is not None:
            names = {_fold(n): n for n in ncw}
            if query in names:
                ncw_hit = names[query]
            else:
                longest = [n for k, n in names.items() if query.startswith(k + "-")]
                if longest:
                    ncw_hit = max(longest, key=len)
        if ncw_hit is not None:
            result.update(
                {
                    "status": "present",
                    "match": "presence-only",
                    "matched_name": ncw_hit,
                    "smc": None,
                    "device_code": None,
                    "pin_shape": None,
                    "source_index": "network-config-wizard-images (presence-only)",
                    "evidence_strength": "presence-only",
                    "note": "the model is named by a presence-only index; no SmC or pin shape is available",
                }
            )
        else:
            result.update(
                {
                    "status": "absent",
                    "message": f"absent from generation {generation}",
                    "searched": ["device-definitions: name, firmware name, family wildcard, ordering suffix"]
                    + (["network-config-wizard-images (presence-only)"] if ncw is not None else []),
                    "evidence_strength": "authoritative-index",
                    "smc": None,
                    "device_code": None,
                    "pin_shape": None,
                    "source_index": f"device-definitions ({IODEV_NAME}/{SYMLIB_NAME})",
                }
            )
            if ncw is not None:
                result["caveat"] = PRESENCE_ONLY_NOTE
            near = [d for d in top if query.split("-")[0:2] == _fold(d["name"]).split("-")[0:2]]
            if near:
                result["same_family_names"] = sorted({d["name"] for d in near})[:12]
    if related:
        result["related"] = related[:12]
    return result


def lookup_models(
    document: Mapping[str, Any],
    models: Iterable[str],
    provenance: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    results = [lookup_model(document, model) for model in models]
    generation = dict(document["generation"])
    return {
        "schema_version": LOOKUP_SCHEMA,
        "generation": generation["crestron_database"],
        "generation_record": generation,
        "provenance": dict(provenance) if provenance else None,
        "results": results,
    }


def lookup_in_store(
    store: Any,
    models: Sequence[str],
    *,
    generation: str | None = None,
) -> dict[str, Any]:
    if not models:
        raise DeviceGenerationError("give at least one model")
    document, provenance = load_name_index(store, generation)
    return lookup_models(document, models, provenance)


def lookup_in_index_file(path: Path, models: Sequence[str]) -> dict[str, Any]:
    if not models:
        raise DeviceGenerationError("give at least one model")
    data = Path(path).read_bytes()
    document = json.loads(data)
    if document.get("schema_version") != NAME_INDEX_SCHEMA:
        raise DeviceGenerationError("name index schema is unsupported")
    provenance = {"index_file": Path(path).name, "sha256": hashlib.sha256(data).hexdigest(), "promoted": False}
    return lookup_models(document, models, provenance)


def regenerate_cues(
    symlib: bytes,
    pinned: Mapping[str, Any],
    *,
    generation: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    symbols = load_symbols(symlib)
    out_symbols: dict[str, Any] = {}
    unchanged = 0
    changed: list[dict[str, Any]] = []
    carried: list[str] = []
    removed: list[str] = []
    output_names_differ: list[int] = []
    pinned_symbols: Mapping[str, Any] = pinned["symbols"]
    for smc in sorted(pinned_symbols, key=int):
        before = pinned_symbols[smc]
        record = symbols.get(int(smc))
        if record is None:
            removed.append(smc)
            out_symbols[smc] = before
            continue
        if not record.regenerable():
            carried.append(smc)
            out_symbols[smc] = before
            continue
        after = record.literal_entry()
        out_symbols[smc] = after
        if any(after[k] != after[k + "_out"] for k in _SIG_KINDS):
            output_names_differ.append(int(smc))
        delta = _symbol_delta(before, after)
        if delta:
            changed.append({"smc": int(smc), "name": record.name, **delta})
        else:
            unchanged += 1
    candidate = {
        "_cresdb": generation,
        "_libver": pinned.get("_libver"),
        "symbols": out_symbols,
    }
    report = {
        "schema_version": CUES_DIFF_SCHEMA,
        "from_generation": pinned.get("_cresdb"),
        "to_generation": generation,
        "symbols_pinned": len(pinned_symbols),
        "unchanged": unchanged,
        "changed": changed,
        "carried_forward_expandable": [int(s) for s in carried],
        "absent_from_new_generation": [int(s) for s in removed],
        "output_cues_added": len(pinned_symbols) - len(carried) - len(removed),
        "output_names_differ_from_input_names": len(output_names_differ),
        "output_names_differ_smcs": output_names_differ,
    }
    return candidate, report


def discover_cues(symlib: bytes, generation: str, device_database: str | None):
    from .device_cues import installed_rows

    return {"_cresdb": generation, "_device_db": device_database, "_libver": symbol_library_release(symlib),
            "_source_sha256": hashlib.sha256(symlib).hexdigest(), "symbols": dict(installed_rows(symlib))}


def symbol_library_release(symlib: bytes) -> str:
    releases = {
        fields["RelVrs"]
        for fields in parse_tio(symlib[: 1 << 16])
        if fields.get("ObjTp") == "FSgntr" and fields.get("RelVrs")
    }
    if len(releases) != 1:
        raise DeviceGenerationError("symbol library declares no single RelVrs")
    return releases.pop()


def dump_cues(document: Mapping[str, Any]) -> bytes:
    text = json.dumps(document, separators=(",", ":"), ensure_ascii=True)
    for char, escape in (("'", "\\u0027"), ("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026")):
        text = text.replace(char, escape)
    return text.encode("ascii")


def promote_cues(
    symlib: bytes,
    pinned: Mapping[str, Any],
    *,
    generation: str,
    device_database: str | None,
    add_smcs: Iterable[int] = (),
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not _GENERATION.fullmatch(generation):
        raise DeviceGenerationError("generation must look like 228.55.001.00")
    symbols = load_symbols(symlib)
    requested = sorted({int(smc) for smc in add_smcs} - {int(smc) for smc in pinned["symbols"]})
    unusable = [smc for smc in requested if smc not in symbols or not symbols[smc].regenerable()]
    if unusable:
        raise DeviceGenerationError(
            f"generation {generation} cannot regenerate SmC {', '.join(map(str, unusable))}"
        )
    widened = {**pinned, "symbols": {**pinned["symbols"], **{str(smc): {} for smc in requested}}}
    candidate, diff = regenerate_cues(symlib, widened, generation=generation)
    if diff["absent_from_new_generation"]:
        raise DeviceGenerationError(
            f"pinned SmC absent from generation {generation}: "
            + ", ".join(map(str, diff["absent_from_new_generation"]))
        )
    previous = pinned.get("_carried_forward") or {}
    carried_from = previous.get("generation") or pinned.get("_cresdb")
    carried = diff["carried_forward_expandable"]
    document: dict[str, Any] = {
        "_cresdb": generation,
        "_device_db": device_database,
        "_libver": symbol_library_release(symlib),
        "_carried_forward": {
            "generation": carried_from,
            "reason": "expandable: the symbol library synthesises these names; the definition text does not carry them",
            "smcs": carried,
        },
        "symbols": candidate["symbols"],
    }
    added = set(requested)
    report = {
        "schema_version": CUES_PROMOTION_SCHEMA,
        "from_generation": pinned.get("_cresdb"),
        "to_generation": generation,
        "device_database": device_database,
        "libver": document["_libver"],
        "symbols": len(document["symbols"]),
        "regenerated": len(document["symbols"]) - len(carried),
        "added": requested,
        "carried_forward": {"generation": carried_from, "count": len(carried)},
        "input_cues_changed": [c for c in diff["changed"] if c["smc"] not in added],
    }
    return document, report


def _symbol_delta(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, Any]:
    delta: dict[str, Any] = {}
    for kind in ("digital", "analog", "serial"):
        old, new = list(before.get(kind) or []), list(after[kind])
        if old != new:
            renamed = [
                {"pin": i + 1, "from": old[i], "to": new[i]}
                for i in range(min(len(old), len(new)))
                if old[i] != new[i]
            ]
            delta[kind] = {
                "count_from": len(old),
                "count_to": len(new),
                "renamed": renamed[:20],
                "renamed_total": len(renamed),
            }
    if dict(before.get("params") or {}) != dict(after["params"]):
        delta["params"] = {
            "count_from": len(before.get("params") or {}),
            "count_to": len(after["params"]),
        }
    return delta


def annotate_gls_part_cn(
    document: Mapping[str, Any], report: Mapping[str, Any], name: str = "GLS-PART-CN"
) -> dict[str, Any]:
    """Say which pinned cue changes touch the symbols a given model resolves to."""

    entries = [d for d in document["devices"] if _fold(d["name"]).startswith(_fold(name))]
    smcs = sorted({d["smc"] for d in entries if d["smc"] is not None})
    changed = {c["smc"]: c for c in report["changed"]}
    differing = set(report.get("output_names_differ_smcs", ()))
    return {
        "model": name,
        "definitions": [d["name"] for d in entries],
        "smcs": smcs,
        "input_cues_changed_in_candidate": [changed[s] for s in smcs if s in changed],
        "input_cues_unchanged": [s for s in smcs if s not in changed],
        "output_names_differ_from_input_names": [s for s in smcs if s in differing],
    }


INNOEXTRACT_ENV = "SIMPLWIN_INNOEXTRACT"


def extract_installer(installer: Path, destination: Path, *, executable: str | None = None) -> Path:
    from simplwin_assets.sources import InnoPayloadExtractor, SourceError

    tool = executable or os.environ.get(INNOEXTRACT_ENV) or "innoextract"
    try:
        InnoPayloadExtractor(tool).extract(installer, destination)
    except SourceError as exc:
        raise DeviceGenerationError(
            f"{exc} (extractor: {tool}; set --innoextract or ${INNOEXTRACT_ENV})"
        ) from exc
    return destination


def overlay_tree(base: Path, overlay: Path) -> dict[str, Any]:
    """Overlay names case-insensitively and retain the base file on collision."""

    identical = 0
    differing: list[str] = []
    if base.is_symlink() or base.is_junction():
        raise DeviceGenerationError("generation tree must be a regular directory")
    for source in sorted(p for p in _generation_paths(overlay) if p.is_file()):
        relative = source.relative_to(overlay)
        destination = base
        for part in relative.parts[:-1]:
            known = {c.name.casefold(): c for c in destination.iterdir()}
            destination = known.get(part.casefold(), destination / part)
            if destination.is_symlink() or destination.is_junction():
                raise DeviceGenerationError("generation tree contains a symlink or junction")
            destination.mkdir(exist_ok=True)
        known = {c.name.casefold(): c for c in destination.iterdir()}
        kept = known.get(relative.name.casefold())
        if kept is None:
            kept = destination / relative.name
            try:
                publish_new(source, kept)
                continue
            except FileExistsError:
                pass
        if kept.is_symlink() or kept.is_junction() or not kept.is_file():
            raise DeviceGenerationError("overlay collision must be a regular file")
        if sha256_file(kept) == sha256_file(source):
            identical += 1
        else:
            differing.append(relative.as_posix())
    return {"kept": "crestron-database", "identical": identical, "differing": sorted(differing)}


def select_store_installers(store: Any, installer_version: str | None = None) -> tuple[Any, Any]:
    def key(version: str) -> tuple[int, ...]:
        return _version_key(version.split("+", 1)[0])

    snapshots = sorted(
        (s for s in store.list_snapshots() if s.snapshot_id == DATABASES_SNAPSHOT),
        key=lambda s: key(s.version),
    )
    if snapshots:
        if installer_version:
            snapshots = [
                s
                for s in snapshots
                if any(r.asset_id == INSTALLER_ASSET and r.version == installer_version for r in s.assets)
            ]
        if not snapshots:
            raise DeviceGenerationError(f"no {DATABASES_SNAPSHOT} snapshot holds Crestron Database {installer_version}")
        refs = {r.asset_id: r for r in snapshots[-1].assets}
        if INSTALLER_ASSET not in refs or DEVICE_INSTALLER_ASSET not in refs:
            raise DeviceGenerationError(
                f"{DATABASES_SNAPSHOT}@{snapshots[-1].version} must hold both the Crestron Database "
                "and the Device Database installer"
            )
        return tuple(store.get_asset(refs[a].asset_id, refs[a].version) for a in (INSTALLER_ASSET, DEVICE_INSTALLER_ASSET))  # type: ignore[return-value]

    def latest(asset_id: str, version: str | None = None) -> Any:
        found = sorted(
            (a for a in store.list_assets() if a.asset_id == asset_id and (version is None or a.version == version)),
            key=lambda a: key(a.version),
        )
        return found[-1] if found else None

    control = latest(INSTALLER_ASSET, installer_version)
    device = latest(DEVICE_INSTALLER_ASSET)
    if control is None:
        raise DeviceGenerationError(f"no {INSTALLER_ASSET} asset in the store; acquire one with `assets update-candidate`")
    if device is None:
        raise DeviceGenerationError(
            f"no {DEVICE_INSTALLER_ASSET} asset in the store; the device definitions ship in the Device Database"
        )
    return control, device


_INSTALLER_NAME = re.compile(r"^crestron_database_([0-9]{3}\.[0-9]{2,3}\.[0-9]{3}\.[0-9]{2})\.exe$", re.I)
_DEVICE_INSTALLER_NAME = re.compile(r"^device_database_([0-9]{3}\.[0-9]{2,3}\.[0-9]{3}\.[0-9]{2})\.exe$", re.I)


def _installer_record(path: Path, filename: str | None = None) -> dict[str, Any]:
    return {"filename": filename or path.name, "sha256": sha256_file(path), "size": path.stat().st_size}


def _write_json(path: Path, document: Mapping[str, Any]) -> str:
    from simplwin_assets.models import canonical_json

    payload = canonical_json(document)
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def is_generation(version: str) -> bool:
    return bool(_GENERATION.fullmatch(version))


def refresh_generation(
    *,
    out_dir: Path,
    pinned_cues: Path | None = None,
    tree: Path | None = None,
    installer: Path | None = None,
    device_installer: Path | None = None,
    generation: str | None = None,
    device_database: str | None = None,
    store: Any | None = None,
    innoextract: str | None = None,
    installer_name: str | None = None,
    device_installer_name: str | None = None,
) -> dict[str, Any]:
    """Overlay the separate Device Database installer for iodev.tio and symlib.tio before indexing the candidate."""

    if (tree is None) == (installer is None):
        raise DeviceGenerationError("give exactly one of tree or installer")
    if device_installer is not None and installer is None:
        raise DeviceGenerationError("a device installer is overlaid on an installer, not on a tree")
    out_dir = Path(out_dir)
    installer_record: dict[str, Any] | None = None
    device_record: dict[str, Any] | None = None
    if installer is not None:
        installer = Path(installer)
        name = installer_name or installer.name
        if generation is None:
            match = _INSTALLER_NAME.match(name)
            if match is None:
                raise DeviceGenerationError("installer name carries no generation; pass generation")
            generation = match.group(1)
        installer_record = _installer_record(installer, name)
    if device_installer is not None:
        device_installer = Path(device_installer)
        name = device_installer_name or device_installer.name
        if device_database is None:
            match = _DEVICE_INSTALLER_NAME.match(name)
            if match is None:
                raise DeviceGenerationError("device installer name carries no version; pass device_database")
            device_database = match.group(1)
        device_record = _installer_record(device_installer, name)
    if generation is None:
        raise DeviceGenerationError("a tree needs an explicit generation")
    if not _GENERATION.fullmatch(generation):
        raise DeviceGenerationError("generation must look like 228.55.001.00")
    target = out_dir / generation
    if target.exists():
        raise DeviceGenerationError(f"generation output already exists: {target}")
    out_dir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f".{generation}.partial-", dir=out_dir))
    try:
        os.chmod(work, 0o755)
        receipt = _build_generation(
            work,
            target,
            pinned_cues=pinned_cues,
            tree=tree,
            installer=installer,
            device_installer=device_installer,
            generation=generation,
            device_database=device_database,
            installer_record=installer_record,
            device_record=device_record,
            store=store,
            innoextract=innoextract,
        )
        try:
            publish_new(work, target)
        except OSError as exc:
            raise DeviceGenerationError(f"could not move the finished generation into {target}: {exc}") from exc
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return receipt


def _build_generation(
    work: Path,
    target: Path,
    *,
    pinned_cues: Path | None,
    tree: Path | None,
    installer: Path | None,
    device_installer: Path | None,
    generation: str,
    device_database: str | None,
    installer_record: dict[str, Any] | None,
    device_record: dict[str, Any] | None,
    store: Any | None,
    innoextract: str | None,
) -> dict[str, Any]:
    overlay: dict[str, Any] | None = None
    if installer is not None:
        tree = extract_installer(installer, work / "extracted", executable=innoextract)
        if device_installer is not None:
            staged = extract_installer(device_installer, work / "device-extracted", executable=innoextract)
            overlay = overlay_tree(tree, staged)
            shutil.rmtree(staged)
    assert tree is not None

    document = build_name_index(
        tree,
        generation=generation,
        device_database=device_database,
        installer=installer_record,
        device_installer=device_record,
    )
    files = find_generation_files(tree)
    symlib = _read_bounded(files["symlib"])  # type: ignore[arg-type]
    pinned = {}
    if pinned_cues is None:
        candidate = discover_cues(symlib, generation, device_database)
        diff = {"schema_version": CUES_DIFF_SCHEMA, "from_generation": None, "to_generation": generation,
                "discovered": len(candidate["symbols"])}
    else:
        pinned = json.loads(Path(pinned_cues).read_text(encoding="utf-8-sig"))
        candidate, diff = regenerate_cues(symlib, pinned, generation=generation)
        diff["gls_part_cn"] = annotate_gls_part_cn(document, diff)

    outputs = {
        "name_index": (work / "device-name-index.json", NAME_INDEX_ASSET, "crestron-device-name-index", document),
        "cues_candidate": (work / "device_cues.candidate.json", CUES_CANDIDATE_ASSET, "crestron-device-cues-candidate", candidate),
        "cues_diff": (work / "device-cues-diff.json", CUES_DIFF_ASSET, "crestron-device-cues-diff", diff),
    }
    receipt: dict[str, Any] = {
        "schema_version": REFRESH_SCHEMA,
        "generation": generation,
        "device_database": device_database,
        "tree_source": "installer" if installer is not None else "installed-tree",
        "extraction_path": "pure-linux text definitions (innoextract + iodev.tio/symlib.tio); no COM, no database password",
        "installer": installer_record,
        "device_database_installer": device_record,
        "overlay": overlay,
        "name_index_devices": len(document["devices"]),
        "mdb_current_release": document["generation"]["mdb_current_release"],
        "pinned_cues_generation": pinned.get("_cresdb"),
        "cues_diff": {k: (v if not isinstance(v, list) else len(v)) for k, v in diff.items() if k not in {"gls_part_cn"}},
        "files": {},
        "promoted": False,
    }
    for key, (path, asset_id, kind, content) in outputs.items():
        digest = _write_json(path, content)
        receipt["files"][key] = {"path": str(target / path.name), "sha256": digest, "asset_id": asset_id}
    if store is not None:
        receipt["store"] = _stage_candidate(store, generation, outputs, installer_record, device_record)
    _write_json(work / "generation.json", receipt)
    return receipt


def _stage_candidate(
    store: Any,
    generation: str,
    outputs: Mapping[str, tuple[Path, str, str, Any]],
    installer_record: Mapping[str, Any] | None,
    device_record: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    from simplwin_assets.models import AssetRef, AssetSnapshot

    metadata = {"generation": generation, "derived_from": "crestron-database-text-definitions"}
    if installer_record:
        metadata["installer_sha256"] = str(installer_record["sha256"])
    if device_record:
        metadata["device_installer_sha256"] = str(device_record["sha256"])
    refs = []
    for key, (path, asset_id, kind, _content) in outputs.items():
        descriptor = store.import_file(
            path,
            asset_id=asset_id,
            version=generation,
            kind=kind,
            logical_path=f"device-generations/{generation}/{path.name}",
            source_uri=f"derived:crestron-database/{generation}",
            license_class="organization-licensed",
            distribution="full-mirror",
            media_type="application/json",
            metadata=metadata,
        )
        refs.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    snapshot = AssetSnapshot(
        GENERATION_SNAPSHOT,
        generation,
        tuple(refs),
        state="candidate",
        validation={"extraction": "pending", "promotion": "not-requested"},
    )
    store.create_snapshot(snapshot)
    return {"snapshot_id": GENERATION_SNAPSHOT, "version": generation, "state": "candidate"}


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".") if part.isdigit())


def list_generations(store: Any) -> list[str]:
    versions = [a.version for a in store.list_assets() if a.asset_id == NAME_INDEX_ASSET]
    return sorted(versions, key=_version_key)


def _promoted_generation(store: Any, available: Sequence[str]) -> str | None:
    try:
        version = store.resolve_channel(GENERATION_SNAPSHOT).version
    except Exception:  # noqa: BLE001 - no channel means nothing is promoted
        return None
    return version if version in available else None


def load_name_index(store: Any, generation: str | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read one content-locked name index; return (document, provenance)."""

    available = list_generations(store)
    if not available:
        raise DeviceGenerationError(
            "no device name index in the asset store; run `simplwin catalog device-refresh` with --output and one of --tree, --installer or --from-store"
        )
    chosen = generation or _promoted_generation(store, available) or available[-1]
    if chosen not in available:
        raise DeviceGenerationError(f"generation {chosen} is not indexed (have: {', '.join(available)})")
    descriptor = store.get_asset(NAME_INDEX_ASSET, chosen)
    blob = Path(store.blob_path(descriptor.sha256))
    data = blob.read_bytes()
    if hashlib.sha256(data).hexdigest() != descriptor.sha256:
        raise DeviceGenerationError("name index blob does not match its content lock")
    document = json.loads(data)
    if document.get("schema_version") != NAME_INDEX_SCHEMA:
        raise DeviceGenerationError("name index schema is unsupported")
    try:
        snapshot = store.get_snapshot(GENERATION_SNAPSHOT, chosen)
        state = snapshot.state
    except Exception:  # noqa: BLE001 - provenance only
        state = "unknown"
    promoted = False
    try:
        promoted = store.resolve_channel(GENERATION_SNAPSHOT).version == chosen
    except Exception:  # noqa: BLE001 - no channel means not promoted
        promoted = False
    provenance = {
        "asset": f"{NAME_INDEX_ASSET}@{chosen}",
        "sha256": descriptor.sha256,
        "snapshot_state": state,
        "promoted": promoted,
        "latest_selected": generation is None,
        "available_generations": available,
    }
    return document, provenance
