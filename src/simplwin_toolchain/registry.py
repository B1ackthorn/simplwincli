"""Lossless ``.reg`` text parsing: a preamble, then ``[key]`` sections with verbatim value lines."""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["RegistrySection", "ParsedRegistry", "parse_registry"]


@dataclass(frozen=True)
class RegistrySection:
    key: str
    header_suffix: str
    body: tuple[str, ...]

    def render(self) -> str:
        header = f"[{self.key}]"
        if self.header_suffix:
            header = f"{header} {self.header_suffix}"
        return "\n".join((header, *self.body))


@dataclass(frozen=True)
class ParsedRegistry:
    preamble: str
    sections: tuple[RegistrySection, ...]

    def render(self) -> str:
        parts = [self.preamble] if self.preamble else []
        parts.extend(section.render() for section in self.sections)
        return "\n\n".join(parts) + "\n"

    def find(self, key: str) -> RegistrySection | None:
        lowered = key.lower()
        for section in self.sections:
            if section.key.lower() == lowered:
                return section
        return None

    def find_all(self, key: str) -> tuple[RegistrySection, ...]:
        lowered = key.lower()
        return tuple(section for section in self.sections if section.key.lower() == lowered)


def parse_registry(text: str) -> ParsedRegistry:
    preamble_lines: list[str] = []
    sections: list[RegistrySection] = []
    current_key: str | None = None
    current_suffix = ""
    current_body: list[str] = []
    started = False

    def _finalize_body(body: list[str]) -> list[str]:
        while body and body[-1] == "":
            body.pop()
        return body

    for line in text.split("\n"):
        if line.startswith("[") and "]" in line:
            if started:
                sections.append(
                    RegistrySection(
                        current_key, current_suffix, tuple(_finalize_body(current_body))
                    )
                )
            started = True
            close = line.index("]")
            current_key = line[1:close]
            current_suffix = line[close + 1 :].strip()
            current_body = []
        elif not started:
            preamble_lines.append(line)
        else:
            current_body.append(line)
    if started:
        sections.append(
            RegistrySection(current_key, current_suffix, tuple(_finalize_body(current_body)))
        )

    preamble = "\n".join(preamble_lines).rstrip("\n")
    return ParsedRegistry(preamble, tuple(sections))
