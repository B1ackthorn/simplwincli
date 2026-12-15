import io
import json
import socket
import stat
import struct
import threading
import time
import zlib

import paramiko
import pytest

import simplwin_cli
from simplwin_fsio import write_atomic
from simplwin_session import panel


def _chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


PNG = (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
       + _chunk(b"IDAT", zlib.compress(b"\0\x10\x20\x30")) + _chunk(b"IEND", b""))
LOG_PATH = "/logs/ScreenShots/ScreenShot.png"


class PanelServer(paramiko.ServerInterface):
    def __init__(self):
        self.logins = 0
        self.commands = []
        self.files = []
        self.path = "/mnt/sdcard/ROMDISK" + LOG_PATH
        self.saved = b"PNG File Saved!\r\n"
        self.data = PNG
        self.size = len(PNG)
        self.directory_mode = stat.S_IFDIR | 0o755
        self.stall_sftp = False
        self.shell_ready = threading.Event()
        self.stopped = threading.Event()

    def check_auth_password(self, username, password):
        self.logins += 1
        if (username, password) == ("operator", "fixture"):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.shell_ready.set()
        return True

    def serve(self, listener, key):
        sock, _ = listener.accept()
        with paramiko.Transport(sock) as transport:
            transport.add_server_key(key)
            transport.set_subsystem_handler("sftp", paramiko.SFTPServer, PanelFiles)
            transport.start_server(server=self)
            shell = transport.accept(5)
            if shell is None or not self.shell_ready.wait(5):
                return
            shell.sendall(b"TSW-1070>")
            command = bytearray()
            while not command.endswith(b"\r"):
                data = shell.recv(100)
                if not data:
                    return
                command.extend(data)
            self.commands.append(bytes(command))
            shell.sendall(f"Generating a screen shot to {self.path}\r\n".encode())
            if self.saved:
                shell.sendall(self.saved[:6])
                shell.sendall(self.saved[6:])
            self.stopped.wait(10)


class PanelFiles(paramiko.SFTPServerInterface):
    def __init__(self, server):
        super().__init__(server)
        self.panel = server

    def lstat(self, path):
        info = paramiko.SFTPAttributes()
        if self.panel.stall_sftp:
            self.panel.stopped.wait(5)
        if path == "/logs/ScreenShots":
            info.st_mode = self.panel.directory_mode
        elif path == LOG_PATH:
            info.st_mode = stat.S_IFREG | 0o644
            info.st_size = self.panel.size
        else:
            return paramiko.SFTP_NO_SUCH_FILE
        return info

    def open(self, path, flags, attr):
        self.panel.files.append(path)
        if path != LOG_PATH:
            return paramiko.SFTP_NO_SUCH_FILE
        handle = paramiko.SFTPHandle(flags)
        handle.readfile = io.BytesIO(self.panel.data)
        return handle


@pytest.fixture(scope="module")
def key():
    return paramiko.RSAKey.generate(2048)


@pytest.fixture
def device(tmp_path, monkeypatch, key):
    server = PanelServer()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        pins = tmp_path / "known_hosts"
        pins.write_text(f"[{host}]:{port} {key.get_name()} {key.get_base64()}\n")
        account = tmp_path / "console.env"
        write_atomic(account, b"CRESTRON_USER=operator\nCRESTRON_PASS=fixture\n")
        for env, value in {
            "SIMPLWIN_CREDENTIAL_ENV_FILE": account, "SIMPL_KNOWN_HOSTS": pins,
            "SIMPLWIN_AUTH_LEDGER_DIR": tmp_path / "ledger", "SIMPLWIN_SESSION_LEASE_DIR": tmp_path / "leases",
            "SIMPLWIN_TARGET_ROUTES": "",
        }.items():
            monkeypatch.setenv(env, str(value))
        thread = threading.Thread(target=server.serve, args=(listener, key), daemon=True)
        thread.start()
        try:
            yield server, lambda: panel.capture_screenshot(host, port=port)
        finally:
            server.stopped.set()
            thread.join(5)
    assert not thread.is_alive()
    assert server.logins == 1
    assert server.commands == [b"SCREENSHOT\r"]
    assert not list((tmp_path / "leases").glob("*.lease.json"))


def test_capture_downloads_the_named_png_on_one_ssh_connection(device, tmp_path):
    server, capture = device
    image = capture()
    out = tmp_path / "capture.png"
    meta = image.save(out)
    assert out.read_bytes() == PNG
    assert meta == {"path": str(out), "size_bytes": len(PNG), "captured_utc": image.captured_utc}
    assert image.captured_utc.endswith("+00:00")
    assert server.files == [LOG_PATH]
    with pytest.raises(FileExistsError):
        image.save(out)


@pytest.mark.parametrize(("setting", "value", "reason"), [
    ("saved", b"You do not have permission to execute SCREENSHOT\r\n", "DENIED"),
    ("size", panel.MAX_PNG_BYTES + 1, "SIZE"),
    ("path", "/mnt/sdcard/ROMDISK/other/ScreenShot.png", "PATH"),
    ("path", "/outside/logs/ScreenShot.png", "PATH"),
    ("path", "/logs/../ScreenShot.png", "PATH"),
    ("directory_mode", stat.S_IFLNK | 0o777, "PATH"),
    ("saved", b"", "TIMEOUT"),
    ("stall_sftp", True, "TIMEOUT"),
])
def test_refused_captures_never_open_a_file(device, monkeypatch, setting, value, reason):
    server, capture = device
    setattr(server, setting, value)
    if reason == "TIMEOUT":
        monkeypatch.setattr(panel, "CAPTURE_TIMEOUT", 0.5)
    with pytest.raises(panel.PanelScreenshotError, match=f"PANEL-SCREENSHOT-{reason}"):
        capture()
    assert server.files == []


class _FrozenClock:
    def __getattr__(self, name):
        return getattr(time, name)

    def monotonic(self):
        return 0.0


class _IdleThreading:
    class Timer:
        def __init__(self, interval, function):
            self.daemon = False

        def start(self):
            pass

        def cancel(self):
            pass

        def join(self):
            pass

    def __getattr__(self, name):
        return getattr(threading, name)


@pytest.mark.parametrize("idle_watchdog", [False, True])
def test_an_expired_capture_is_a_timeout_whatever_the_clock_reads(device, monkeypatch, idle_watchdog):
    server, capture = device
    server.saved = b""
    monkeypatch.setattr(panel, "CAPTURE_TIMEOUT", 0.5)
    monkeypatch.setattr(panel, "time", _FrozenClock())
    if idle_watchdog:
        monkeypatch.setattr(panel, "threading", _IdleThreading())
    with pytest.raises(panel.PanelScreenshotError, match="PANEL-SCREENSHOT-TIMEOUT"):
        capture()
    assert server.files == []


def test_growing_file_is_refused_after_bounded_read(device):
    server, capture = device
    server.data += b"more"
    with pytest.raises(panel.PanelScreenshotError, match="PANEL-SCREENSHOT-SIZE"):
        capture()


def test_cli_reports_the_file_it_wrote_and_refuses_to_overwrite(tmp_path, monkeypatch, capsys):
    from simplwin_session import panel_cli

    calls = []

    def capture(host, *, port):
        calls.append((host, port))
        return panel.PanelScreenshot(PNG, "2020-01-01T00:00:00+00:00")

    monkeypatch.setattr(panel_cli, "capture_screenshot", capture)
    path = tmp_path / "capture.png"
    args = ["panel", "screenshot", "panel.invalid", "--output", str(path)]
    assert simplwin_cli.main(args) == 0
    assert path.read_bytes() == PNG
    assert json.loads(capsys.readouterr().out) == {
        "path": str(path), "size_bytes": len(PNG), "captured_utc": "2020-01-01T00:00:00+00:00",
    }
    assert simplwin_cli.main(args) == 1
    assert calls == [("panel.invalid", 22)]
