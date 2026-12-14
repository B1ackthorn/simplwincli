from __future__ import annotations

from dataclasses import dataclass
import re


EXTENSION_TARGET = "home-extension/net472"


@dataclass(frozen=True)
class HomeNames:
    driver: str
    core: str | None

    @classmethod
    def extension(cls, driver: str) -> HomeNames:
        if not isinstance(driver, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,119}", driver):
            raise ValueError("invalid Home extension assembly name")
        return cls(driver, None)

    @property
    def driver_dll(self) -> str:
        return f"{self.driver}.dll"

    @property
    def driver_dat(self) -> str:
        return f"{self.driver}.dat"

    @property
    def package(self) -> str:
        return f"{self.driver}.pkg"

    @property
    def metadata_source(self) -> str:
        return f"{self.driver}.json"

    @property
    def embedded_resource(self) -> str:
        return f"{self.driver}.{self.driver}.json"

    @property
    def core_members(self) -> tuple[str, ...]:
        if self.core is None:
            return ()
        return (f"core/{self.core}.Bcl.dll", f"core/{self.core}.dll", f"core/{self.core}.Crestron.dll")

    @property
    def loader(self) -> str:
        if self.core is None:
            raise ValueError("standalone extension has no loader")
        return f"{self.core}.CrestronLoader"

    @property
    def members(self) -> tuple[str, ...]:
        if self.core is None:
            return (self.driver_dll, self.driver_dat, f"uidefinitions/{self.driver}.xml", "translations/en-US.json")
        return (
            self.driver_dll,
            self.driver_dat,
            f"{self.core}.Ota.dll",
            f"{self.loader}.exe",
            "BouncyCastle.Cryptography.dll",
            f"uidefinitions/{self.driver}.xml",
            *self.core_members,
            "translations/en-US.json",
        )

    @property
    def assemblies(self) -> tuple[str, ...]:
        return tuple(name for name in self.members if name.endswith((".dll", ".exe")) and name != self.driver_dll)


def home_names() -> HomeNames:
    from simplwin_controller.site_profile import load_site_profile

    layout = load_site_profile().home_layout
    return HomeNames(layout.driver, layout.core)
