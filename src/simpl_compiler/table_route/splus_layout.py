"""Use SDK nuspec references and observed vendor link order to distinguish linked and carried files."""

from __future__ import annotations

import io
import re
import struct
import zipfile
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from hashlib import sha256
from xml.etree import ElementTree

from . import splus

IDENTITY_DOMAIN = b"simplwin.simplsharp-sdk-reference/v1\x00"
SDK_RELEASE = "2.21.157"

# The SDK nuspec supplies these reference names. Link versus carry order comes from vendor archives.
SDK_REFERENCES = frozenset(
    {
        "d00d466b3f14b6a72c8ed8212578082d2344bbca5bc3e3505da08a271fc81ae5",
        "290490ae7fa27fc138a2b0c86fbe836101144ba4266a34310bd000525cc0fdc3",
        "3ac4a49fae2d6afe72c0547c05f864176071a445d179eeb8994f9a347ac78196",
        "b26c2ba4b8eb6ac59fe72c866a76c79e218a163c6f2a105b812092d7d4dd0e11",
        "d897a5d9059a8cf33d8491ecb2e6f3fe8e974fcc8e9a47dff5241289c28fcd1c",
        "2e8a982d6d743c6989bcdb6fd74e1eec20e84106304e74c22bd743872b626b1d",
        "7e132db32411d8a498d8220889a1f436cf7ad75ad024d4f6627257acaf5a8323",
        "616c8d773542f3ebfed2278281555fcf97ff4f627156407168fe955806e50dde",
        "323e28209a216b0ff9aed12aa1a1aaa789514059076d5cdc5a18c1214b18f96a",
        "9a234861e41d1372a369553f2e697f2945cc9f113288b42815071a8ef94f6bdb",
        "4477c63fb214acbe3957e4788b17142833b69382a4c6956ae5785fcf49028fac",
        "249b6ed2fd5d623902525e56b4a4521728898aa42fd0b588906ade82af5504c7",
        "926bc55fc6e7e1d2ce30bba032b847b8b7563e1a6b1f2c72583d2980da53e877",
    }
)
# Of those, the two the vendor links beside a library's own assemblies.
SDK_LINKED = frozenset(
    {
        "290490ae7fa27fc138a2b0c86fbe836101144ba4266a34310bd000525cc0fdc3",
        "9a234861e41d1372a369553f2e697f2945cc9f113288b42815071a8ef94f6bdb",
    }
)
# A file outside the SDK's list that the vendor orders among the SDK's, carried from the container.
SORTED_WITH_SDK = frozenset({"ca544d8d3dae0d22036caedf004693bb3fc0b77365d19f97c302a00b883a04d4"})
# A file outside the SDK's list that the vendor supplies itself and orders by container position.
HOST_CARRIED = frozenset({"7c451a5b11a50ae3b0e2e520c97e7c613c484853bbcf9c1ed074dfa822440102"})

@dataclass(frozen=True)
class Rules:
    sdk_references: frozenset[str] = SDK_REFERENCES
    sdk_linked: frozenset[str] = SDK_LINKED
    sorted_with_sdk: frozenset[str] = SORTED_WITH_SDK
    host_carried: frozenset[str] = HOST_CARRIED


PINNED = Rules()

ASSEMBLY_SUFFIX = ".dll"
SYMBOLS_SUFFIX = ".pdb"
SHIPPED_SUFFIXES = (ASSEMBLY_SUFFIX, SYMBOLS_SUFFIX)
# Executables are not part of the evidence: a container holding one is refused.
UNPROVEN_SUFFIXES = (".exe",)
MANIFEST_MEMBER = "ProgramInfo.config"

CONTAINER_UNREADABLE = "simplsharp-container-unreadable"
CONTAINER_UNPROVEN = "simplsharp-container-member-unproven"
HOST_FILE_MISSING = "simplsharp-host-file-missing"

MAX_CONTAINER_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 512
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_EXTRACTED_BYTES = 256 * 1024 * 1024
MAX_NUSPEC_BYTES = 1024 * 1024

_SYSTEM_NAME = re.compile(r"<SystemName>([^<]*)</SystemName>")


class ContainerError(ValueError):
    def __init__(self, code: str, detail: str = "", *, missing: tuple[str, ...] = ()) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.missing = missing


def identity(name: str) -> str:
    return sha256(IDENTITY_DOMAIN + name.casefold().encode("utf-8")).hexdigest()


def reference_identities(nuspec: bytes | str) -> frozenset[str]:
    """Identities of the files a SDK package's nuspec lists as references, in every framework group."""

    data = nuspec.encode("utf-8") if isinstance(nuspec, str) else nuspec
    if len(data) > MAX_NUSPEC_BYTES or b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ContainerError(CONTAINER_UNREADABLE, "nuspec is oversized or declares entities")
    try:
        root = ElementTree.fromstring(data.lstrip(b"\xef\xbb\xbf"))
    except ElementTree.ParseError as error:
        raise ContainerError(CONTAINER_UNREADABLE, "nuspec is not XML") from error
    found = set()
    for element in root.iter():
        if element.tag.rpartition("}")[2] == "reference" and element.get("file"):
            found.add(identity(element.get("file")))
    return frozenset(found)


def read_members(data: bytes) -> dict[str, bytes]:
    """Every member of a container by name, in container order, or :class:`ContainerError`."""

    if len(data) > MAX_CONTAINER_BYTES:
        raise ContainerError(CONTAINER_UNREADABLE, "container is too large")
    members: dict[str, bytes] = {}
    seen: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_MEMBERS:
                raise ContainerError(CONTAINER_UNREADABLE, "container has too many members")
            for info in infos:
                name = info.filename
                if (
                    info.is_dir()
                    or not name
                    or any(char in name for char in "/\\:")
                    or name in {".", ".."}
                    or any(ord(char) < 32 for char in name)
                    or info.flag_bits & 1
                ):
                    raise ContainerError(CONTAINER_UNPROVEN, "a member name or kind is outside the proven set")
                if name.casefold() in seen:
                    raise ContainerError(CONTAINER_UNREADABLE, "container repeats a member name")
                seen.add(name.casefold())
                total += info.file_size
                if info.file_size > MAX_MEMBER_BYTES or total > MAX_EXTRACTED_BYTES:
                    raise ContainerError(CONTAINER_UNREADABLE, "container exceeds the byte limit")
                members[name] = archive.read(info)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError) as error:
        raise ContainerError(CONTAINER_UNREADABLE, type(error).__name__) from error
    return members


def build_stamp(data: bytes) -> int | None:
    try:
        if data[:2] != b"MZ":
            return None
        header = struct.unpack_from("<I", data, 0x3C)[0]
        if data[header : header + 4] != b"PE\0\0":
            return None
        return struct.unpack_from("<I", data, header + 8)[0]
    except struct.error:
        return None


def prefer(first: bytes, second: bytes) -> bytes | None:
    """The vendor ships the later build timestamp; equal or unreadable stamps leave precedence unresolved."""

    older, newer = build_stamp(first), build_stamp(second)
    if older is None or newer is None or older == newer:
        return None
    return first if older > newer else second


def main_assembly(members: Mapping[str, bytes], key: str) -> str | None:
    """The library's own assembly: the one its manifest names, else the one named like the library."""

    by_fold = {name.casefold(): name for name in members}
    manifest = by_fold.get(MANIFEST_MEMBER.casefold())
    candidates = []
    if manifest is not None:
        match = _SYSTEM_NAME.search(members[manifest].decode("utf-8-sig", "replace"))
        if match and match.group(1).strip():
            candidates.append(match.group(1).strip())
    candidates.append(key)
    for stem in candidates:
        found = by_fold.get((stem + ASSEMBLY_SUFFIX).casefold())
        if found is not None:
            return found
    return None


@dataclass(frozen=True)
class ContainerLayout:
    """Host-supplied files retain their archive position even though their bytes come from the lock."""

    library: splus.Library
    own: Mapping[str, bytes]
    host: tuple[str, ...]
    assemblies: Mapping[str, bytes]
    main: str | None


def _suffix(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:].lower() if dot >= 0 else ""


def layout(
    members: Mapping[str, bytes], *, key: str, runtime: Collection[str], rules: Rules = PINNED
) -> ContainerLayout:
    shipped = {name.casefold() for name in runtime}
    main = main_assembly(members, key)
    # The main assembly and its debug file lead; the rest keep container order.
    lead: list[str] = []
    if main is not None:
        symbols = (main[: -len(ASSEMBLY_SUFFIX)] + SYMBOLS_SUFFIX).casefold()
        lead = [main, *(name for name in members if name.casefold() == symbols)]
    linked: list[str] = []
    main_symbols: list[str] = []
    sdk: list[str] = []
    rest: list[str] = []
    for name in (*lead, *(name for name in members if name not in lead)):
        suffix = _suffix(name)
        if suffix in UNPROVEN_SUFFIXES:
            raise ContainerError(CONTAINER_UNPROVEN, "an executable is outside the proven set")
        if suffix not in SHIPPED_SUFFIXES or (suffix == ASSEMBLY_SUFFIX and name.casefold() in shipped):
            continue
        if suffix == SYMBOLS_SUFFIX:
            (main_symbols if name in lead else rest).append(name)
            continue
        ident = identity(name)
        if ident in rules.sdk_linked:
            linked.append(name)
        elif ident in rules.sdk_references or ident in rules.sorted_with_sdk:
            sdk.append(name)
        elif ident in rules.host_carried:
            rest.append(name)
        else:
            linked.append(name)
    sdk.sort(key=str.upper)
    carried = [*main_symbols, *sdk, *rest]
    host = tuple(
        name for name in carried if _suffix(name) == ASSEMBLY_SUFFIX and identity(name) not in rules.sorted_with_sdk
    )
    supplied_by_host = set(host)
    own = {name: members[name] for name in (*linked, *carried) if name not in supplied_by_host}
    assemblies = {name: data for name, data in members.items() if _suffix(name) == ASSEMBLY_SUFFIX}
    return ContainerLayout(splus.Library(tuple(linked), tuple(carried)), own, host, assemblies, main)


def own_assemblies(laid_out: ContainerLayout, rules: Rules = PINNED) -> dict[str, bytes]:
    """The managed assemblies a library supplies itself, not the SDK files its container links or carries."""

    return {
        name: laid_out.own[name]
        for name in laid_out.library.linked
        if _suffix(name) == ASSEMBLY_SUFFIX and identity(name) not in rules.sdk_linked and name in laid_out.own
    }


def linked_in_closure_order(laid_out: ContainerLayout, rules: Rules = PINNED) -> tuple[str, ...]:
    """The linked files in the order the vendor lists their namespaces: the SDK's linked pair last, by name."""

    pair = sorted((name for name in laid_out.library.linked if identity(name) in rules.sdk_linked), key=str.casefold)
    return (*(name for name in laid_out.library.linked if name not in pair), *pair)
