from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping

SITE_PROFILE_ENV = "SIMPLWIN_SITE_PROFILE"
SITE_PROFILE_SCHEMA = "simplwin.site-profile/v1"
NEUTRAL_EVIDENCE_NAMESPACE = "https://simplwincli.invalid/"
MAX_PROFILE_BYTES = 64 * 1024
MAX_NAMING_BYTES = 8 * 1024
_FIELDS = frozenset({"schema_version", "canonical_mcp_url", "mcp_authorization", "evidence_namespace",
                     "remote_route", "registry_terms", "home_layout", "sandbox_namespace", "field_mcp_url", "mcp_text",
                     "operator_token_prefix", "naming_conventions", "programming_standards"})
_HOME_FIELDS = frozenset({"driver", "core"})
_ROUTE_FIELDS = frozenset({"label", "module", "library", "dependency_prefixes", "dependency_files"})
_URL = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:/[A-Za-z0-9._~%/-]*)?")
_AUTHORIZATION = re.compile(r"[A-Za-z][A-Za-z0-9]{0,31} [A-Za-z0-9._~+/=-]{1,2048}")
_TERM = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,63}")
_TERM_TEXT = re.compile(r"[\x20-\x7e]{1,128}")
_LABEL = re.compile(r"[a-z][a-z0-9]{0,31}")
_ASSEMBLY = re.compile(r"[A-Za-z][A-Za-z0-9_.]{0,63}")
_MEMBER = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")


class SiteProfileError(ValueError):
    """The named site profile is absent or malformed; nothing falls back to a default."""


@dataclass(frozen=True)
class RemoteRoute:
    """The route label binds SSH trust names and refusal codes to the same route as its preserved modules."""

    label: str = "node"
    module: str | None = None
    library: str | None = None
    dependency_prefixes: tuple[str, ...] = ()
    dependency_files: tuple[str, ...] = ()

    @property
    def kind(self) -> str:
        return f"{self.label}-socks5"

    def code(self, reason: str) -> str:
        return f"{self.label.upper()}-ROUTE-{reason}"


@dataclass(frozen=True)
class HomeLayout:
    driver: str = "HomeDriver"
    core: str = "HomeCore"


@dataclass(frozen=True)
class McpText:
    route_name: str = "remote network"
    prefix_owner: str = "site"
    prefix_author: str = "site"
    prefix_programs: str = "site"
    example_address: str = "192.0.2.5"


@dataclass(frozen=True)
class SiteProfile:
    """``registry_terms`` pairs each neutral word the packaged registry uses with the site's own."""

    canonical_mcp_url: str | None = None
    evidence_namespace: str = NEUTRAL_EVIDENCE_NAMESPACE
    remote_route: RemoteRoute = RemoteRoute()
    mcp_authorization: str | None = field(default=None, repr=False)
    registry_terms: tuple[tuple[str, str], ...] = ()
    home_layout: HomeLayout = HomeLayout()
    sandbox_namespace: str = "sandbox"
    field_mcp_url: str | None = None
    mcp_text: McpText = McpText()
    operator_token_prefix: str | None = None
    naming_conventions: str = ""
    programming_standards: str = ""

    def localize(self, value: Any) -> Any:
        if not self.registry_terms:
            return value
        terms = dict(self.registry_terms)
        pattern = re.compile("|".join(re.escape(term) for term in sorted(terms, key=len, reverse=True)))

        def walk(item: Any) -> Any:
            if isinstance(item, str):
                return pattern.sub(lambda match: terms[match.group()], item)
            if isinstance(item, list):
                return [walk(entry) for entry in item]
            if isinstance(item, dict):
                return {key: walk(entry) for key, entry in item.items()}
            return item

        return walk(value)


NEUTRAL = SiteProfile()


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SiteProfileError(f"site profile repeats {key}")
        result[key] = value
    return result


def _display_text(document: dict, field: str) -> str:
    if field not in document:
        return ""
    value = document[field]
    if (not isinstance(value, str) or not value.strip()
            or not all(c == "\n" or c.isprintable() for c in value)
            or len(value.encode("utf-8")) > MAX_NAMING_BYTES):
        raise SiteProfileError(f"{field} must be nonblank display text of at most 8192 UTF-8 bytes with LF line breaks")
    return value


def parse_site_profile(data: bytes) -> SiteProfile:
    if len(data) > MAX_PROFILE_BYTES:
        raise SiteProfileError("site profile exceeds its size limit")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SiteProfileError("site profile is not UTF-8 JSON") from exc
    if not isinstance(document, dict) or document.get("schema_version") != SITE_PROFILE_SCHEMA:
        raise SiteProfileError(f"site profile must be a {SITE_PROFILE_SCHEMA} object")
    unknown = sorted(set(document) - _FIELDS)
    if unknown:
        raise SiteProfileError(f"site profile has unknown fields: {', '.join(unknown)}")
    url = document.get("canonical_mcp_url")
    if url is not None and (not isinstance(url, str) or not _URL.fullmatch(url)):
        raise SiteProfileError("canonical_mcp_url must be an https URL")
    namespace = document.get("evidence_namespace", NEUTRAL_EVIDENCE_NAMESPACE)
    if not isinstance(namespace, str) or not _URL.fullmatch(namespace) or not namespace.endswith("/"):
        raise SiteProfileError("evidence_namespace must be an https URL ending in /")
    authorization = document.get("mcp_authorization")
    if authorization is not None and (not isinstance(authorization, str) or not _AUTHORIZATION.fullmatch(authorization)):
        raise SiteProfileError("mcp_authorization must be an Authorization header value")
    field_url = document.get("field_mcp_url")
    if field_url is not None and (not isinstance(field_url, str) or not _URL.fullmatch(field_url)):
        raise SiteProfileError("field_mcp_url must be an https URL")
    namespace_id = document.get("sandbox_namespace", "sandbox")
    if not isinstance(namespace_id, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", namespace_id):
        raise SiteProfileError("sandbox_namespace must be a lowercase identity label")
    token_prefix = document.get("operator_token_prefix")
    if token_prefix is not None and (not isinstance(token_prefix, str)
                                     or not re.fullmatch(r"[a-z][a-z0-9]{1,15}_", token_prefix)):
        raise SiteProfileError("operator_token_prefix must be a short prefix ending in an underscore")
    wording = document.get("mcp_text", {})
    if not isinstance(wording, dict) or set(wording) - McpText.__dataclass_fields__.keys() or not all(
            isinstance(text, str) and _TERM_TEXT.fullmatch(text) for text in wording.values()):
        raise SiteProfileError("mcp_text must map supported names to bounded display text")
    return SiteProfile(operator_token_prefix=token_prefix, sandbox_namespace=namespace_id, field_mcp_url=field_url, mcp_text=McpText(**wording),
                       naming_conventions=_display_text(document, "naming_conventions"),
                       programming_standards=_display_text(document, "programming_standards"),
                       canonical_mcp_url=url, evidence_namespace=namespace,
                       remote_route=_remote_route(document.get("remote_route", {})),
                       mcp_authorization=authorization,
                       registry_terms=_registry_terms(document.get("registry_terms", {})),
                       home_layout=_home_layout(document.get("home_layout", {})))


def _home_layout(value: Any) -> HomeLayout:
    if not isinstance(value, dict) or set(value) - _HOME_FIELDS:
        raise SiteProfileError(f"home_layout may hold only {', '.join(sorted(_HOME_FIELDS))}")
    names = {key: value.get(key, getattr(HomeLayout, key)) for key in _HOME_FIELDS}
    if not all(isinstance(name, str) and _ASSEMBLY.fullmatch(name) for name in names.values()) or len(set(names.values())) != 2:
        raise SiteProfileError("home_layout.driver and core must be distinct assembly names")
    return HomeLayout(**names)


def _registry_terms(value: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, dict) or len(value) > 32 or not all(
            _TERM.fullmatch(neutral) and isinstance(text, str) and _TERM_TEXT.fullmatch(text)
            for neutral, text in value.items()):
        raise SiteProfileError("registry_terms must map a few neutral words to the site's own text")
    return tuple(sorted(value.items()))


def _remote_route(value: Any) -> RemoteRoute:
    if not isinstance(value, dict) or set(value) - _ROUTE_FIELDS:
        raise SiteProfileError(f"remote_route may hold only {', '.join(sorted(_ROUTE_FIELDS))}")
    label = value.get("label", RemoteRoute.label)
    if not isinstance(label, str) or not _LABEL.fullmatch(label):
        raise SiteProfileError("remote_route.label must be a short lowercase word")
    names = {key: value.get(key) for key in ("module", "library")}
    if (names["module"] is None) != (names["library"] is None) or any(
            name is not None and (not isinstance(name, str) or not _ASSEMBLY.fullmatch(name))
            for name in names.values()):
        raise SiteProfileError("remote_route.module and library must both be assembly names, or both absent")
    lists = {}
    for key in ("dependency_prefixes", "dependency_files"):
        items = value.get(key, [])
        if not isinstance(items, list) or len(items) > 16 or not all(
                isinstance(item, str) and _MEMBER.fullmatch(item) for item in items):
            raise SiteProfileError(f"remote_route.{key} must be a short list of lowercase member names")
        lists[key] = tuple(items)
    return RemoteRoute(label, names["module"], names["library"], **lists)


def load_site_profile(environ: Mapping[str, str] | None = None) -> SiteProfile:
    path = (os.environ if environ is None else environ).get(SITE_PROFILE_ENV, "")
    if not path:
        return NEUTRAL
    try:
        data = Path(path).expanduser().read_bytes()
    except OSError as exc:
        raise SiteProfileError(f"{SITE_PROFILE_ENV} names a file that cannot be read") from exc
    return parse_site_profile(data)
