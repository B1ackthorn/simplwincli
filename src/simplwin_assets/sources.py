"""Upstream adapters only acquire bytes; the registry validates and promotes them."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import base64
import shutil
import subprocess
import tempfile
from typing import Any, Mapping, Protocol, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
import xml.etree.ElementTree as ET


MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_PACKAGE_BYTES = 8 * 1024 * 1024 * 1024


class SourceError(RuntimeError):
    pass


class TransientSourceError(SourceError):
    """A transfer that stalled or dropped; a clean retry may succeed."""


class SecretResolver(Protocol):
    def resolve(self, reference: str) -> str: ...


class EnvironmentDevSecretResolver:
    """Development-only adapter; production uses a vault/keyring plugin."""

    prefix = "env-dev:"

    def resolve(self, reference: str) -> str:
        if not reference.startswith(self.prefix):
            raise SourceError("environment resolver accepts only env-dev references")
        name = reference[len(self.prefix) :]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise SourceError("invalid environment secret reference")
        value = os.environ.get(name)
        if not value:
            raise SourceError(f"secret environment variable is unset: {name}")
        if any(character in value for character in "\x00\r\n"):
            raise SourceError("resolved secret is invalid")
        return value


class FileSecretResolver:
    """Resolve private, file-backed vault references within a secret mount."""

    prefix = "vault:"

    def __init__(self, root: str | Path = "/run/secrets") -> None:
        self.root = Path(root).expanduser().absolute()
        if self.root.is_symlink() or not self.root.is_dir():
            raise SourceError("secret mount must be a regular directory")

    def resolve(self, reference: str, *, multiline: bool = False) -> str:
        if not reference.startswith(self.prefix):
            raise SourceError("file secret resolver accepts only vault references")
        relative = reference[len(self.prefix) :]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,190}", relative):
            raise SourceError("invalid vault secret reference")
        path = self.root.joinpath(*relative.split("/"))
        if not path.resolve(strict=False).is_relative_to(self.root.resolve()):
            raise SourceError("secret reference escaped its mount")
        from simplwin_fsio.privacy import PrivateFileError, private_input

        if any(parent.is_symlink() for parent in path.parents if parent.is_relative_to(self.root)):
            raise SourceError("a secret path cannot traverse a symlink")
        try:
            with private_input(path, label="secret file") as stream:
                data = stream.read(64 * 1024 + 1)
            if len(data) > 64 * 1024:
                raise SourceError("secret exceeds size limit")
            value = data.decode("utf-8").removesuffix("\n").removesuffix("\r")
        except FileNotFoundError:
            raise SourceError(f"secret is unavailable: {reference}") from None
        except (OSError, UnicodeError, PrivateFileError):
            raise SourceError("secret file must be private, regular and readable") from None
        if not value or any(c in value for c in ("\x00" if multiline else "\x00\r\n")):
            raise SourceError("resolved secret is invalid")
        return value


class LayeredSecretResolver:
    prefix = FileSecretResolver.prefix
    ENV_PREFIX = "SIMPLWIN_"

    def __init__(self, root: str | Path | None = None, environ: Mapping[str, str] | None = None) -> None:
        self.files = None
        if root is not None and Path(root).expanduser().is_dir():
            self.files = FileSecretResolver(root)
        self.environ = os.environ if environ is None else environ

    @classmethod
    def variable(cls, reference: str) -> str:
        name = reference[len(cls.prefix):]
        return cls.ENV_PREFIX + re.sub(r"[^A-Za-z0-9]", "_", name).upper()

    def resolve(self, reference: str, *, multiline: bool = False) -> str:
        if not reference.startswith(self.prefix):
            raise SourceError("secret resolver accepts only vault references")
        if self.files is not None:
            try:
                return self.files.resolve(reference, multiline=multiline)
            except SourceError as exc:
                if not str(exc).startswith("secret is unavailable"):
                    raise
        variable = self.variable(reference)
        value = self.environ.get(variable)
        if not value:
            relative = reference[len(self.prefix):]
            raise SourceError(
                f"secret is unavailable: {reference} (set {variable}, or put the file {relative} "
                "in the secret directory, SIMPLWIN_SECRET_ROOT)"
            )
        if any(c in value for c in ("\x00" if multiline else "\x00\r\n")):
            raise SourceError("resolved secret is invalid")
        return value


@dataclass(frozen=True)
class HttpPolicy:
    allowed_hosts: tuple[str, ...]
    timeout_seconds: float = 120.0
    max_bytes: int = MAX_PACKAGE_BYTES

    def __post_init__(self) -> None:
        if not self.allowed_hosts or any(
            not isinstance(host, str) or not host or "/" in host for host in self.allowed_hosts
        ):
            raise SourceError("HTTP policy requires normalized allowed hosts")
        if not 0 < self.timeout_seconds <= 3600:
            raise SourceError("HTTP timeout must be between 0 and 3600 seconds")
        if not 0 < self.max_bytes <= MAX_PACKAGE_BYTES:
            raise SourceError("HTTP byte limit is invalid")


class _SameAllowlistRedirect(HTTPRedirectHandler):
    def __init__(self, allowed_hosts: set[str]) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname not in self.allowed_hosts:
            raise SourceError("upstream redirect left the HTTPS host allowlist")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class HttpSource:
    def __init__(self, policy: HttpPolicy) -> None:
        self.policy = policy
        self._hosts = set(policy.allowed_hosts)
        self._opener = build_opener(_SameAllowlistRedirect(self._hosts))

    def _request(self, url: str, *, accept: str = "application/octet-stream"):
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or parsed.hostname not in self._hosts
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise SourceError("upstream URL violates the HTTPS host policy")
        request = Request(
            url,
            headers={"Accept": accept, "User-Agent": "SimplWinCLI-assets/1"},
        )
        try:
            return self._opener.open(request, timeout=self.policy.timeout_seconds)
        except HTTPError as exc:
            raise SourceError(f"upstream returned HTTP {exc.code}") from exc
        except URLError as exc:
            raise SourceError(f"upstream request failed: {exc.reason}") from exc

    def read_bounded(self, url: str, *, max_bytes: int = MAX_MANIFEST_BYTES) -> bytes:
        with self._request(url, accept="application/json, application/xml, text/xml") as response:
            length = response.headers.get("Content-Length")
            if length is not None and int(length) > max_bytes:
                raise SourceError("upstream document exceeds size limit")
            payload = response.read(max_bytes + 1)
        if len(payload) > max_bytes:
            raise SourceError("upstream document exceeds size limit")
        return payload

    def download(self, url: str, destination: str | Path, *, expected_size: int | None = None) -> int:
        output = Path(destination).expanduser().absolute()
        if output.exists() or output.is_symlink():
            raise SourceError("download destination must not exist")
        output.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_temp = tempfile.mkstemp(prefix=f".{output.name}.", dir=output.parent)
        temp = Path(raw_temp)
        size = 0
        try:
            with os.fdopen(fd, "wb") as target, self._request(url) as response:
                length = response.headers.get("Content-Length")
                if length is not None and int(length) > self.policy.max_bytes:
                    raise SourceError("upstream package exceeds size limit")
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > self.policy.max_bytes:
                        raise SourceError("upstream package exceeds size limit")
                    target.write(chunk)
                target.flush()
                os.fsync(target.fileno())
            if expected_size is not None and size != expected_size:
                raise SourceError(
                    f"upstream package size disagrees: expected {expected_size}, received {size}"
                )
            os.replace(temp, output)
            return size
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
            temp.unlink(missing_ok=True)


@dataclass(frozen=True)
class NuGetPackageVersion:
    package_id: str
    version: str
    package_url: str


class NuGetV3Source:
    def __init__(
        self,
        *,
        flat_container: str = "https://api.nuget.org/v3-flatcontainer/",
    ) -> None:
        parsed = urlsplit(flat_container)
        if parsed.scheme != "https" or not parsed.hostname:
            raise SourceError("NuGet flat container must use HTTPS")
        self.base = flat_container.rstrip("/") + "/"
        self.http = HttpSource(HttpPolicy((str(parsed.hostname),)))

    def versions(self, package_id: str) -> tuple[str, ...]:
        normalized = _nuget_id(package_id)
        payload = self.http.read_bounded(urljoin(self.base, f"{normalized}/index.json"))
        try:
            value = json.loads(payload, object_pairs_hook=_unique_json)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SourceError(f"NuGet version index is invalid: {exc}") from exc
        versions = value.get("versions") if isinstance(value, Mapping) else None
        if not isinstance(versions, list) or not versions:
            raise SourceError("NuGet version index contains no versions")
        result: list[str] = []
        for version in versions:
            if not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,127}", version):
                raise SourceError("NuGet version index contains an invalid version")
            result.append(version)
        return tuple(result)

    def package(self, package_id: str, version: str) -> NuGetPackageVersion:
        normalized = _nuget_id(package_id)
        if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,127}", version):
            raise SourceError("NuGet version is invalid")
        lowered = version.lower()
        url = urljoin(self.base, f"{normalized}/{lowered}/{normalized}.{lowered}.nupkg")
        return NuGetPackageVersion(package_id, version, url)

    def download(self, package_id: str, version: str, destination: str | Path) -> int:
        return self.http.download(self.package(package_id, version).package_url, destination)


@dataclass(frozen=True)
class CrestronDependency:
    product_id: str
    version: str
    minimum_version: str
    optional: bool


@dataclass(frozen=True)
class CrestronProduct:
    product_id: str
    name: str
    version: str
    date: str
    download_path: str
    size_hint_bytes: int | None
    dependencies: tuple[CrestronDependency, ...]

    @property
    def filename(self) -> str:
        return PurePosixPath(self.download_path).name


class CrestronMasterManifestSource:
    """Parse the public Master Installer product manifest without executing it."""

    DEFAULT_URL = "https://www.crestron.com/liveupdate/MasterInstallerSFTP.xml"

    def __init__(self, manifest_url: str = DEFAULT_URL) -> None:
        parsed = urlsplit(manifest_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise SourceError("Crestron manifest URL must use HTTPS")
        self.manifest_url = manifest_url
        self.http = HttpSource(HttpPolicy((str(parsed.hostname),)))

    def discover(self) -> tuple[CrestronProduct, ...]:
        payload = self.http.read_bounded(self.manifest_url)
        if b"<!DOCTYPE" in payload.upper() or b"<!ENTITY" in payload.upper():
            raise SourceError("Crestron manifest must not contain DTD/entities")
        try:
            root = ET.fromstring(payload)
        except ET.ParseError as exc:
            raise SourceError(f"Crestron manifest XML is invalid: {exc}") from exc
        if root.tag != "UpdateInformation":
            raise SourceError("Crestron manifest root is unexpected")
        products: list[CrestronProduct] = []
        seen: set[str] = set()
        for node in root.findall("Product"):
            product_id = node.attrib.get("Id", "")
            version = node.attrib.get("Version", "")
            name = _required_text(node, "Name")
            date = _required_text(node, "Date")
            download_path = _required_text(node, "Download")
            if not re.fullmatch(r"[0-9]{1,8}", product_id) or product_id in seen:
                raise SourceError("Crestron manifest product ID is invalid/duplicate")
            if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._-]{0,127}", version):
                raise SourceError(f"Crestron product {product_id} version is invalid")
            if "\\" in download_path or ".." in PurePosixPath(download_path).parts:
                raise SourceError(f"Crestron product {product_id} download path is unsafe")
            if not download_path.startswith("/"):
                download_path = "/" + download_path
            size_hint = _size_hint(node.find("Size"))
            dependencies: list[CrestronDependency] = []
            dependency_root = node.find("Dependency")
            if dependency_root is not None:
                for dependency in dependency_root.findall("Product"):
                    dep_id = dependency.attrib.get("Id", "")
                    dep_version = dependency.attrib.get("Version", "")
                    minimum = dependency.attrib.get("MinRequiredVersion", "")
                    optional = dependency.attrib.get("OptionalDependency", "0") == "1"
                    if not re.fullmatch(r"[0-9]{1,8}", dep_id):
                        raise SourceError("Crestron dependency ID is invalid")
                    dependencies.append(
                        CrestronDependency(dep_id, dep_version, minimum, optional)
                    )
            seen.add(product_id)
            products.append(
                CrestronProduct(
                    product_id,
                    name,
                    version,
                    date,
                    download_path,
                    size_hint,
                    tuple(dependencies),
                )
            )
        if not products:
            raise SourceError("Crestron manifest contains no products")
        return tuple(products)

    @staticmethod
    def select(
        products: Sequence[CrestronProduct],
        *,
        product_ids: Sequence[str] = ("9", "10"),
    ) -> tuple[CrestronProduct, ...]:
        by_id = {product.product_id: product for product in products}
        missing = [product_id for product_id in product_ids if product_id not in by_id]
        if missing:
            raise SourceError(f"Crestron manifest is missing products: {missing}")
        return tuple(by_id[product_id] for product_id in product_ids)

    def download_url(self, product: CrestronProduct) -> str:
        parsed = urlsplit(self.manifest_url)
        return f"{parsed.scheme}://{parsed.netloc}{product.download_path}"


class InnoPayloadExtractor:
    """Non-executing extraction through the open-source native innoextract tool."""

    def __init__(self, executable: str = "innoextract", *, timeout_seconds: float = 900.0) -> None:
        resolved = shutil.which(executable)
        if resolved is None:
            raise SourceError("innoextract is unavailable")
        self.executable = resolved
        self.timeout_seconds = timeout_seconds

    def extract(self, installer: str | Path, destination: str | Path) -> tuple[Path, ...]:
        source = Path(installer).expanduser().absolute()
        output = Path(destination).expanduser().absolute()
        if source.is_symlink() or not source.is_file():
            raise SourceError("installer must be a regular non-symlink file")
        if output.exists():
            raise SourceError("extraction destination must not exist")
        output.mkdir(parents=True, mode=0o700)
        try:
            completed = subprocess.run(
                [self.executable, "--extract", "--silent", "--output-dir", str(output), str(source)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout_seconds,
                check=False,
                env={"PATH": os.environ.get("PATH", "")},
            )
        except subprocess.TimeoutExpired as exc:
            raise SourceError("innoextract timed out") from exc
        if completed.returncode != 0:
            message = completed.stderr.decode("utf-8", "replace")[:500]
            raise SourceError(f"innoextract failed ({completed.returncode}): {message}")
        files: list[Path] = []
        for path in output.rglob("*"):
            if path.is_symlink():
                raise SourceError("extracted payload contains a symlink")
            if path.is_file():
                if not path.resolve().is_relative_to(output.resolve()):
                    raise SourceError("extracted payload escaped destination")
                files.append(path)
        if not files:
            raise SourceError("installer extraction produced no files")
        return tuple(sorted(files))


@dataclass(frozen=True)
class SftpCredentialRefs:
    username_ref: str
    password_ref: str

    def __post_init__(self) -> None:
        for value in (self.username_ref, self.password_ref):
            if not re.fullmatch(
                r"(vault|keyring|env-dev):[A-Za-z0-9][A-Za-z0-9._/-]{0,190}",
                value,
            ):
                raise SourceError("SFTP credentials must be secret references")


class SftpSource:
    def __init__(
        self,
        host: str,
        *,
        host_key_sha256: str,
        credentials: SftpCredentialRefs,
        secrets: SecretResolver,
        port: int = 22,
        timeout_seconds: float = 120.0,
        stall_seconds: float = 60.0,
    ) -> None:
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
            raise SourceError("SFTP host is invalid")
        if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}=*", host_key_sha256):
            raise SourceError("SFTP host key fingerprint must be SHA256 base64")
        if isinstance(port, bool) or not 1 <= port <= 65535:
            raise SourceError("SFTP port is invalid")
        self.host = host
        self.port = port
        self.host_key_sha256 = host_key_sha256.rstrip("=")
        self.credentials = credentials
        self.secrets = secrets
        self.timeout_seconds = timeout_seconds
        self.stall_seconds = stall_seconds

    def download(
        self,
        remote_path: str,
        destination: str | Path,
        *,
        max_bytes: int = MAX_PACKAGE_BYTES,
    ) -> int:
        path = PurePosixPath(remote_path)
        if not path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
            raise SourceError("SFTP remote path must be canonical and absolute")
        output = Path(destination).expanduser().absolute()
        if output.exists() or output.is_symlink():
            raise SourceError("download destination must not exist")
        try:
            import paramiko
        except ImportError as exc:
            raise SourceError("paramiko is required for SFTP acquisition") from exc
        username = self.secrets.resolve(self.credentials.username_ref)
        password = self.secrets.resolve(self.credentials.password_ref)
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        transport = None
        sftp = None
        output.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_temp = tempfile.mkstemp(prefix=f".{output.name}.", dir=output.parent)
        temp = Path(raw_temp)
        try:
            transport = paramiko.Transport((self.host, self.port))
            transport.banner_timeout = self.timeout_seconds
            transport.start_client(timeout=self.timeout_seconds)
            # Verify the host key before authenticating, even on the first connection.
            server_key = transport.get_remote_server_key()
            fingerprint = "SHA256:" + base64.b64encode(
                __import__("hashlib").sha256(server_key.asbytes()).digest()
            ).decode("ascii").rstrip("=")
            if not __import__("hmac").compare_digest(
                fingerprint.encode(), self.host_key_sha256.encode()
            ):
                raise SourceError("SFTP server host key does not match the pinned fingerprint")
            try:
                transport.auth_password(username=username, password=password)
            except paramiko.AuthenticationException as exc:
                raise SourceError("SFTP authentication failed") from exc
            if not transport.is_authenticated():
                raise SourceError("SFTP authentication failed")
            sftp = paramiko.SFTPClient.from_transport(transport)
            sftp.get_channel().settimeout(self.stall_seconds)
            attributes = sftp.stat(remote_path)
            if attributes.st_size < 0 or attributes.st_size > max_bytes:
                raise SourceError("SFTP package exceeds size limit")
            size = 0
            with sftp.open(remote_path, "rb") as source, os.fdopen(fd, "wb") as target:
                source.prefetch(attributes.st_size, max_concurrent_requests=32)
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise SourceError("SFTP package exceeds size limit")
                    target.write(chunk)
                target.flush()
                os.fsync(target.fileno())
            if size != attributes.st_size:
                raise TransientSourceError("SFTP transfer ended before the full package arrived")
            os.replace(temp, output)
            return size
        except SourceError:
            raise
        except TimeoutError as exc:
            raise TransientSourceError(f"SFTP transfer stalled: no data for {self.stall_seconds:g} seconds") from exc
        except (OSError, EOFError, paramiko.SSHException) as exc:
            raise TransientSourceError(f"SFTP transfer failed: {type(exc).__name__}: {str(exc)[:200]}") from exc
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
            temp.unlink(missing_ok=True)
            if sftp is not None:
                sftp.close()
            if transport is not None:
                transport.close()


def _nuget_id(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value):
        raise SourceError("NuGet package ID is invalid")
    return value.lower()


def _required_text(node: ET.Element, name: str) -> str:
    child = node.find(name)
    value = child.text.strip() if child is not None and child.text else ""
    if not value or len(value) > 2048 or any(character in value for character in "\x00\r\n"):
        raise SourceError(f"Crestron product field is missing/invalid: {name}")
    return value


def _size_hint(node: ET.Element | None) -> int | None:
    if node is None or not node.text:
        return None
    try:
        value = float(node.text.strip())
    except ValueError as exc:
        raise SourceError("Crestron product size hint is invalid") from exc
    units = node.attrib.get("Units", "").upper()
    multiplier = {"B": 1, "KB": 1024, "MB": 1024 * 1024, "GB": 1024**3}.get(units)
    if multiplier is None or value < 0:
        raise SourceError("Crestron product size units are invalid")
    return round(value * multiplier)


def _unique_json(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SourceError(f"duplicate JSON key: {key}")
        result[key] = value
    return result
