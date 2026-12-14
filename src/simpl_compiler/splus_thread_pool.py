"""Derive the compile-only SIMPL+ event delegate from the selected runtime's assembly references."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
import json

from .splus_assembly_identity import AssemblyIdentity, public_key_token, read_identity, read_public_key, read_references
from .splus_library import SPlusLibraryError, is_managed_assembly
from .splus_managed import ManagedCompileError, compile_assembly

NAME = "SmartThreadPoolCE"
FILE = NAME + ".dll"
EVENT_DELEGATE = "Amib.Threading.Internal.SmartThreadSPLUSGLobalEventHandler"


@dataclass(frozen=True)
class StandIn:
    identity: AssemblyIdentity
    public_key: bytes = field(repr=False)

    def build(self) -> bytes:
        version = ".".join(map(str, self.identity.version))
        namespace, name = EVENT_DELEGATE.rsplit(".", 1)
        source = (
            "using System.Reflection;\n"
            f'[assembly: AssemblyVersion("{version}")]\n'
            f'[assembly: AssemblyCulture({json.dumps(self.identity.culture)})]\n'
            f"namespace {namespace} {{\n"
            f"    public delegate object {name}(object info);\n"
            "}\n"
        )
        image = compile_assembly(source, self.identity.name, {}, reference_public_key=self.public_key)
        if read_identity(image) != self.identity:
            raise ManagedCompileError("the event delegate reference has a different assembly identity")
        return image


def identify(runtime: Iterable[tuple[str, bytes]]) -> StandIn:
    required = set()
    keys: dict[bytes, set[bytes]] = {}
    for name, data in runtime:
        if not name.casefold().endswith((".dll", ".exe")) or not is_managed_assembly(data):
            continue
        required.update(ref for ref in read_references(data) if ref.name.lower() == NAME.lower())
        key = read_public_key(data)
        if key:
            keys.setdefault(public_key_token(key), set()).add(key)
    if len(required) != 1:
        raise SPlusLibraryError("runtime references do not establish one thread pool identity")
    identity, = required
    matches = keys.get(identity.public_key_token, set())
    if len(matches) != 1:
        raise SPlusLibraryError("runtime has no unique matching thread pool public key")
    key, = matches
    return StandIn(identity, key)
