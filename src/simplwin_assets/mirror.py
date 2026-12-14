"""Read-only registry HTTP service and digest-verifying full-mirror client."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Iterable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .models import AssetDescriptor, AssetRef, AssetSnapshot, MIRROR_SCHEMA, canonical_json
from .store import AssetConflictError, AssetStore


MAX_INDEX_BYTES = 64 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024


class MirrorError(RuntimeError):
    pass


class _RejectRedirect(HTTPRedirectHandler):
    """Mirror origins are pinned by configuration; never forward bearer auth."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


@dataclass(frozen=True)
class MirrorSyncResult:
    assets_imported: int
    assets_present: int
    snapshots_imported: int
    channels_updated: int
    bytes_downloaded: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "simplwin.asset-mirror-result/v1",
            "assets_imported": self.assets_imported,
            "assets_present": self.assets_present,
            "snapshots_imported": self.snapshots_imported,
            "channels_updated": self.channels_updated,
            "bytes_downloaded": self.bytes_downloaded,
        }


class MirrorClient:
    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout_seconds: float = 120.0,
        allow_http_loopback: bool = False,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            raise MirrorError("mirror URL must be absolute HTTP(S)")
        if (
            parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise MirrorError(
                "mirror URL must not contain credentials, query parameters, or fragments"
            )
        loopback = parsed.hostname in {"127.0.0.1", "::1", "localhost"}
        if parsed.scheme != "https" and not (allow_http_loopback and loopback):
            raise MirrorError("mirror transport requires HTTPS (HTTP allowed only on loopback)")
        if token is not None and (not token or any(ch in token for ch in "\x00\r\n")):
            raise MirrorError("mirror token is invalid")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(float(timeout_seconds))
            or not 0 < float(timeout_seconds) <= 3600
        ):
            raise MirrorError("mirror timeout must be greater than zero and at most 3600s")
        self.base_url = base_url.rstrip("/") + "/"
        self.token = token
        self.timeout_seconds = float(timeout_seconds)
        self._opener = build_opener(_RejectRedirect())

    @classmethod
    def from_token_env(
        cls,
        base_url: str,
        token_env: str,
        **kwargs: Any,
    ) -> "MirrorClient":
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token_env):
            raise MirrorError("token_env is invalid")
        token = os.environ.get(token_env)
        if not token:
            raise MirrorError(f"mirror token environment variable is unset: {token_env}")
        return cls(base_url, token=token, **kwargs)

    def _request(self, relative: str, *, method: str = "GET"):
        headers = {"Accept": "application/json", "User-Agent": "SimplWinCLI-assets/1"}
        if self.token is not None:
            headers["Authorization"] = f"Bearer {self.token}"
        request = Request(urljoin(self.base_url, relative), headers=headers, method=method)
        try:
            return self._opener.open(request, timeout=self.timeout_seconds)
        except HTTPError as exc:
            raise MirrorError(f"mirror returned HTTP {exc.code} for {relative}") from exc
        except URLError as exc:
            raise MirrorError(f"mirror request failed for {relative}: {exc.reason}") from exc

    def index(self) -> Mapping[str, Any]:
        with self._request("v1/index") as response:
            length = response.headers.get("Content-Length")
            if length is not None and int(length) > MAX_INDEX_BYTES:
                raise MirrorError("mirror index exceeds size limit")
            payload = response.read(MAX_INDEX_BYTES + 1)
        if len(payload) > MAX_INDEX_BYTES:
            raise MirrorError("mirror index exceeds size limit")
        try:
            value = json.loads(payload, object_pairs_hook=_unique_object)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise MirrorError(f"mirror index is invalid JSON: {exc}") from exc
        if not isinstance(value, Mapping) or value.get("schema_version") != MIRROR_SCHEMA:
            raise MirrorError(f"mirror index schema must be {MIRROR_SCHEMA}")
        return value

    def sync_all(self, store: AssetStore) -> MirrorSyncResult:
        descriptors, snapshots, validations, channels = _parse_index(self.index())
        if any(descriptor.distribution != "full-mirror" for descriptor in descriptors):
            raise MirrorError("public mirror index contains a non-mirrorable asset")
        return self._sync_documents(
            store,
            descriptors=descriptors,
            snapshots=snapshots,
            validations=validations,
            channels=channels,
        )

    def sync_selection(
        self,
        store: AssetStore,
        *,
        assets: Iterable[AssetRef],
        snapshots: Mapping[tuple[str, str], str],
    ) -> MirrorSyncResult:
        """Sync the complete lock closure from the mirror index without following mutable channels."""

        descriptors, index_snapshots, validations, _channels = _parse_index(self.index())
        descriptor_by_key = _unique_by_key(
            descriptors,
            lambda item: (item.asset_id, item.version),
            "asset",
        )
        snapshot_by_key = _unique_by_key(
            index_snapshots,
            lambda item: (item.snapshot_id, item.version),
            "snapshot",
        )

        requested_assets: dict[tuple[str, str], AssetRef] = {}
        for reference in assets:
            if not isinstance(reference, AssetRef):
                raise MirrorError("selected assets must be AssetRef values")
            key = (reference.asset_id, reference.version)
            existing = requested_assets.get(key)
            if existing is not None and existing != reference:
                raise MirrorError(
                    f"selected asset identity has conflicting digests: {reference.asset_id}@{reference.version}"
                )
            requested_assets[key] = reference
        if not requested_assets:
            raise MirrorError("selected mirror sync requires at least one asset")

        selected_descriptors: list[AssetDescriptor] = []
        for key, reference in sorted(requested_assets.items()):
            descriptor = descriptor_by_key.get(key)
            if descriptor is None:
                raise MirrorError(
                    f"locked asset is absent from mirror: {reference.asset_id}@{reference.version}"
                )
            if descriptor.sha256 != reference.sha256:
                raise MirrorError(
                    f"locked asset digest disagrees with mirror: {reference.asset_id}@{reference.version}"
                )
            if descriptor.distribution != "full-mirror":
                raise MirrorError(
                    f"locked asset is not distributable to agents: {reference.asset_id}@{reference.version}"
                )
            selected_descriptors.append(descriptor)

        selected_snapshots: list[AssetSnapshot] = []
        selected_keys: set[tuple[str, str]] = set()
        for key, expected_digest in sorted(snapshots.items()):
            if (
                not isinstance(key, tuple)
                or len(key) != 2
                or not all(isinstance(part, str) for part in key)
                or not isinstance(expected_digest, str)
            ):
                raise MirrorError("selected snapshot identities/digests are malformed")
            snapshot = snapshot_by_key.get(key)
            if snapshot is None:
                raise MirrorError(f"locked snapshot is absent from mirror: {key[0]}@{key[1]}")
            digest = hashlib.sha256(canonical_json(snapshot.to_dict())).hexdigest()
            if not hmac.compare_digest(digest, expected_digest):
                raise MirrorError(f"locked snapshot digest disagrees with mirror: {key[0]}@{key[1]}")
            missing = sorted(
                f"{reference.asset_id}@{reference.version}"
                for reference in snapshot.assets
                if (reference.asset_id, reference.version) not in requested_assets
                or requested_assets[(reference.asset_id, reference.version)] != reference
            )
            if missing:
                raise MirrorError(
                    "selected asset closure does not contain snapshot assets: "
                    + ", ".join(missing)
                )
            selected_snapshots.append(snapshot)
            selected_keys.add(key)

        selected_validations = [
            document
            for document in validations
            if (str(document.get("snapshot_id")), str(document.get("version")))
            in selected_keys
        ]
        return self._sync_documents(
            store,
            descriptors=selected_descriptors,
            snapshots=selected_snapshots,
            validations=selected_validations,
            channels=(),
        )

    def _sync_documents(
        self,
        store: AssetStore,
        *,
        descriptors: Iterable[AssetDescriptor],
        snapshots: Iterable[AssetSnapshot],
        validations: Iterable[Mapping[str, Any]],
        channels: Iterable[Mapping[str, Any]],
    ) -> MirrorSyncResult:
        descriptors = tuple(descriptors)
        snapshots = tuple(snapshots)
        validations = tuple(validations)
        channels = tuple(channels)

        imported = present = downloaded = 0
        for descriptor in descriptors:
            try:
                local = store.get_asset(descriptor.asset_id, descriptor.version)
            except Exception as exc:
                from .store import AssetNotFoundError

                if not isinstance(exc, AssetNotFoundError):
                    raise
            else:
                if local != descriptor:
                    raise AssetConflictError(
                        f"local immutable identity disagrees: {descriptor.asset_id}@{descriptor.version}"
                    )
                blob = store.blob_path(descriptor.sha256)
                if blob.is_file() and not blob.is_symlink():
                    present += 1
                    continue

            store.tmp_root.mkdir(parents=True, exist_ok=True)
            fd, raw_path = tempfile.mkstemp(prefix="mirror-", dir=store.tmp_root)
            temp = Path(raw_path)
            try:
                digest = hashlib.sha256()
                size = 0
                with os.fdopen(fd, "wb") as output, self._request(
                    f"v1/blobs/sha256/{descriptor.sha256}"
                ) as response:
                    while True:
                        chunk = response.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > descriptor.size:
                            raise MirrorError("mirror blob exceeds declared size")
                        digest.update(chunk)
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                if size != descriptor.size or digest.hexdigest() != descriptor.sha256:
                    raise MirrorError(
                        f"mirror blob verification failed: {descriptor.asset_id}@{descriptor.version}"
                    )
                store.import_verified_file(temp, descriptor)
                imported += 1
                downloaded += size
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
                temp.unlink(missing_ok=True)

        imported_snapshots = 0
        for snapshot in snapshots:
            try:
                existing = store.get_snapshot(snapshot.snapshot_id, snapshot.version)
            except Exception as exc:
                from .store import AssetNotFoundError

                if not isinstance(exc, AssetNotFoundError):
                    raise
                store.create_snapshot(snapshot)
                imported_snapshots += 1
            else:
                if existing != snapshot:
                    raise AssetConflictError(
                        f"local immutable snapshot disagrees: {snapshot.snapshot_id}@{snapshot.version}"
                    )

        for validation in validations:
            store.import_validation(validation)

        channels_updated = 0
        for channel in channels:
            required = {"schema_version", "snapshot_id", "channel", "version", "updated_utc"}
            if set(channel) != required:
                raise MirrorError("mirror channel keys are malformed")
            store.promote(
                str(channel["snapshot_id"]),
                str(channel["version"]),
                channel=str(channel["channel"]),
            )
            channels_updated += 1
        return MirrorSyncResult(imported, present, imported_snapshots, channels_updated, downloaded)


def _parse_index(
    index: Mapping[str, Any],
) -> tuple[
    tuple[AssetDescriptor, ...],
    tuple[AssetSnapshot, ...],
    tuple[Mapping[str, Any], ...],
    tuple[Mapping[str, Any], ...],
]:
    raw_assets = index.get("assets")
    raw_snapshots = index.get("snapshots")
    raw_channels = index.get("channels")
    raw_validations = index.get("validations")
    if not all(
        isinstance(value, list)
        for value in (raw_assets, raw_snapshots, raw_validations, raw_channels)
    ):
        raise MirrorError("mirror index collections are malformed")
    descriptors = tuple(
        AssetDescriptor.from_dict(_mapping(item, "asset")) for item in raw_assets
    )
    snapshots = tuple(
        AssetSnapshot.from_dict(_mapping(item, "snapshot")) for item in raw_snapshots
    )
    validations = tuple(_mapping(item, "validation") for item in raw_validations)
    channels = tuple(_mapping(item, "channel") for item in raw_channels)
    _unique_by_key(descriptors, lambda item: (item.asset_id, item.version), "asset")
    _unique_by_key(snapshots, lambda item: (item.snapshot_id, item.version), "snapshot")
    return descriptors, snapshots, validations, channels


def _unique_by_key(items, key, label: str):
    result = {}
    for item in items:
        identity = key(item)
        if identity in result:
            raise MirrorError(f"mirror index contains a duplicate {label} identity")
        result[identity] = item
    return result


def make_http_handler(store: AssetStore, *, token: str | None):
    """Create a request handler without putting secrets in handler repr/logs."""

    from http.server import BaseHTTPRequestHandler

    class RegistryHandler(BaseHTTPRequestHandler):
        server_version = "SimplWinAssetRegistry/1"

        def log_message(self, format: str, *args: object) -> None:
            # The reverse proxy owns the request audit; suppress the handler's own logging.
            return

        def _authorized(self) -> bool:
            if token is None:
                return True
            header = self.headers.get("Authorization", "")
            expected = f"Bearer {token}"
            return hmac.compare_digest(header.encode(), expected.encode())

        def _deny(self) -> None:
            self.send_response(401)
            self.send_header("WWW-Authenticate", "Bearer")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_HEAD(self) -> None:  # noqa: N802 - stdlib handler API
            self._serve(head=True)

        def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
            self._serve(head=False)

        def _serve(self, *, head: bool) -> None:
            if not self._authorized():
                self._deny()
                return
            if self.path == "/healthz":
                self._bytes(b'{"status":"ok"}\n', "application/json", head=head)
                return
            if self.path == "/v1/index":
                from .models import canonical_json

                self._bytes(canonical_json(store.mirror_manifest()), "application/json", head=head)
                return
            match = re.fullmatch(r"/v1/blobs/sha256/([0-9a-f]{64})", self.path)
            allowed = (
                {
                    descriptor.sha256
                    for descriptor in store.list_assets()
                    if descriptor.distribution == "full-mirror"
                }
                if match is not None
                else set()
            )
            if match is None or match.group(1) not in allowed:
                self.send_error(404)
                return
            path = store.blob_path(match.group(1))
            if not path.is_file() or path.is_symlink():
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(path.stat().st_size))
            self.send_header("ETag", f'"sha256:{match.group(1)}"')
            # Licensed payloads may be cached privately but shared caches must never retain them.
            self.send_header("Cache-Control", "private, immutable")
            self.end_headers()
            if not head:
                with path.open("rb") as source:
                    while True:
                        chunk = source.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        self.wfile.write(chunk)

        def _bytes(self, payload: bytes, media_type: str, *, head: bool) -> None:
            self.send_response(200)
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if not head:
                self.wfile.write(payload)

    return RegistryHandler


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise MirrorError(f"mirror {label} must be an object")
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise MirrorError(f"duplicate mirror index key: {key}")
        result[key] = value
    return result
