from __future__ import annotations

from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
from urllib.error import HTTPError
from urllib.request import urlopen

import pytest

from simplwin_assets import (
    AssetRef,
    AssetSnapshot,
    AssetStore,
    MirrorClient,
    MirrorError,
    canonical_json,
    make_http_handler,
)


def _source_store(tmp_path: Path) -> tuple[AssetStore, bytes]:
    store = AssetStore(tmp_path / "source", create=True)
    payload = b"official module bytes\r\n"
    source = tmp_path / "module.cmc"
    source.write_bytes(payload)
    descriptor = store.import_file(
        source,
        asset_id="crestron/control-db/module",
        version="228.50.003.00",
        kind="stock-module",
        logical_path="Cresdb/Modules/module.cmc",
        source_uri="https://www.crestron.com/liveupdate/Software/module",
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    snapshot = AssetSnapshot(
        "crestron/control-db",
        "228.50.003.00",
        (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
        state="validated",
    )
    store.create_snapshot(snapshot)
    store.promote(snapshot.snapshot_id, snapshot.version)
    return store, payload


def test_authenticated_full_mirror_round_trip(tmp_path: Path) -> None:
    source, payload = _source_store(tmp_path)
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_http_handler(source, token="short-lived-test-token")
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        with pytest.raises(HTTPError) as unauthorized:
            urlopen(base + "/v1/index")
        assert unauthorized.value.code == 401

        target = AssetStore(tmp_path / "target", create=True)
        client = MirrorClient(
            base,
            token="short-lived-test-token",
            allow_http_loopback=True,
        )
        result = client.sync_all(target)
        assert result.assets_imported == 1
        assert result.assets_present == 0
        assert result.snapshots_imported == 1
        assert result.channels_updated == 1
        assert result.bytes_downloaded == len(payload)
        assert target.verify(full=True)["success"] is True
        assert target.resolve_channel("crestron/control-db").version == "228.50.003.00"

        second = client.sync_all(target)
        assert second.assets_imported == 0
        assert second.assets_present == 1
        assert second.bytes_downloaded == 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_plain_http_is_never_allowed_for_remote_hosts() -> None:
    with pytest.raises(MirrorError, match="requires HTTPS"):
        MirrorClient("http://registry.example.test")


def test_url_credentials_are_rejected() -> None:
    with pytest.raises(MirrorError, match="credentials"):
        MirrorClient("https://user:secret@registry.example.test")


def test_redirect_is_rejected_without_forwarding_bearer_token() -> None:
    observed_authorization: list[str | None] = []

    class CaptureHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            observed_authorization.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    capture = ThreadingHTTPServer(("127.0.0.1", 0), CaptureHandler)
    capture_thread = threading.Thread(target=capture.serve_forever, daemon=True)
    capture_thread.start()

    class RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header(
                "Location", f"http://127.0.0.1:{capture.server_port}/capture"
            )
            self.send_header("Content-Length", "0")
            self.end_headers()

    redirect = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    redirect_thread = threading.Thread(target=redirect.serve_forever, daemon=True)
    redirect_thread.start()
    try:
        client = MirrorClient(
            f"http://127.0.0.1:{redirect.server_port}",
            token="must-not-leak",
            allow_http_loopback=True,
        )
        with pytest.raises(MirrorError, match="HTTP 302"):
            client.index()
        assert observed_authorization == []
    finally:
        redirect.shutdown()
        redirect.server_close()
        redirect_thread.join(timeout=2)
        capture.shutdown()
        capture.server_close()
        capture_thread.join(timeout=2)


def test_running_mirror_sees_new_mirrorable_assets_without_restart(tmp_path: Path) -> None:
    store = AssetStore(tmp_path / "source", create=True)
    handler = make_http_handler(store, token=None)
    payload = b"new immutable module"
    source = tmp_path / "new.cmc"
    source.write_bytes(payload)
    descriptor = store.import_file(
        source,
        asset_id="crestron/control-db/new-module",
        version="1.0",
        kind="stock-module",
        logical_path="Cresdb/Modules/new.cmc",
        source_uri="https://www.crestron.com/liveupdate/new.cmc",
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = (
            f"http://127.0.0.1:{server.server_port}/v1/blobs/sha256/"
            f"{descriptor.sha256}"
        )
        with urlopen(url) as response:
            assert response.read() == payload
            assert response.headers["Cache-Control"] == "private, immutable"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_selection_sync_downloads_only_exact_lock_closure(tmp_path: Path) -> None:
    source, first_payload = _source_store(tmp_path)
    second_payload = b"unrelated sdk bytes"
    second_file = tmp_path / "sdk.nupkg"
    second_file.write_bytes(second_payload)
    second = source.import_file(
        second_file,
        asset_id="crestron/sdk/unrelated",
        version="2.0",
        kind="nuget-package",
        logical_path="nuget/unrelated/2.0/sdk.nupkg",
        source_uri="https://api.nuget.org/v3-flatcontainer/unrelated/2.0/sdk.nupkg",
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    source.create_snapshot(
        AssetSnapshot(
            "crestron/sdk",
            "2.0",
            (AssetRef(second.asset_id, second.version, second.sha256),),
            state="validated",
        )
    )
    selected = source.get_snapshot("crestron/control-db", "228.50.003.00")
    selected_digest = sha256(canonical_json(selected.to_dict())).hexdigest()

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_http_handler(source, token="selection-token")
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = AssetStore(tmp_path / "selection-target", create=True)
        result = MirrorClient(
            f"http://127.0.0.1:{server.server_port}",
            token="selection-token",
            allow_http_loopback=True,
        ).sync_selection(
            target,
            assets=selected.assets,
            snapshots={(selected.snapshot_id, selected.version): selected_digest},
        )
        assert result.assets_imported == 1
        assert result.snapshots_imported == 1
        assert result.channels_updated == 0
        assert result.bytes_downloaded == len(first_payload)
        assert [item.asset_id for item in target.list_assets()] == [
            "crestron/control-db/module"
        ]
        assert target.channels() == ()
        assert target.verify(full=True)["success"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_selection_sync_rejects_lock_digest_drift_before_import(tmp_path: Path) -> None:
    source, _ = _source_store(tmp_path)
    selected = source.get_snapshot("crestron/control-db", "228.50.003.00")
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_http_handler(source, token="selection-token")
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = AssetStore(tmp_path / "drift-target", create=True)
        with pytest.raises(MirrorError, match="snapshot digest disagrees"):
            MirrorClient(
                f"http://127.0.0.1:{server.server_port}",
                token="selection-token",
                allow_http_loopback=True,
            ).sync_selection(
                target,
                assets=selected.assets,
                snapshots={(selected.snapshot_id, selected.version): "0" * 64},
            )
        assert target.list_assets() == ()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
