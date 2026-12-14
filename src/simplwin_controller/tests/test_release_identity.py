from __future__ import annotations

import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

import simplwin_cli
from simplwin_controller import doctor, release

SHA = "0123456789abcdef0123456789abcdef01234567"


def test_stamp_rewrites_only_the_stamp_line() -> None:
    text = Path(release.__file__).read_text(encoding="utf-8")
    stamped = release.stamp_text(text, SHA)
    changed = [
        (a, b) for a, b in zip(text.splitlines(), stamped.splitlines()) if a != b
    ]
    assert changed == [(release.STAMP_LINE, f'STAMPED_SOURCE_SHA: str | None = "{SHA}"')]
    namespace: dict = {}
    exec(compile(stamped, "release.py", "exec"), namespace)
    assert namespace["source_identity"]()["source_sha"] == SHA


@pytest.mark.parametrize("sha", ["abc", SHA.upper(), SHA + "0"])
def test_stamp_refuses_anything_but_a_full_commit(sha) -> None:
    with pytest.raises(ValueError):
        release.stamp_text(release.STAMP_LINE, sha)


def test_stamp_refuses_an_already_stamped_text() -> None:
    once = release.stamp_text(release.STAMP_LINE, SHA)
    with pytest.raises(ValueError):
        release.stamp_text(once, SHA)


@pytest.mark.parametrize("origin", ["unknown", "git-checkout", "release-stamp"])
def test_version_reports_package_and_source_identity(origin, monkeypatch, capsys) -> None:
    expected = {"source_sha": SHA, "origin": origin, "dirty": False}
    if origin == "unknown":
        def git_unavailable(*_):
            raise FileNotFoundError("git")

        monkeypatch.setattr(release, "_git", git_unavailable)
        expected.update(source_sha=None, dirty=None)
    elif origin == "git-checkout":
        monkeypatch.setattr(release, "_git", lambda _, verb, *__: SHA if verb == "rev-parse" else "")
    else:
        monkeypatch.setattr(release, "STAMPED_SOURCE_SHA", SHA)

    def version(name):
        assert origin != "release-stamp"
        assert name == "simplwincli"
        return "1.2.3"

    monkeypatch.setattr(doctor.metadata, "version", version)
    if origin != "release-stamp":
        expected["version"] = "1.2.3"
    assert simplwin_cli.main(["version"]) == 0
    assert json.loads(capsys.readouterr().out) == expected


def test_a_copy_outside_the_checkout_that_encloses_it_reports_no_source(monkeypatch) -> None:
    def git(_root, verb, *_args):
        if verb == "ls-files":
            raise subprocess.CalledProcessError(1, "git")
        return SHA

    monkeypatch.setattr(release, "_git", git)
    assert release.source_identity() == {"source_sha": None, "origin": "unknown", "dirty": None}


def test_doctor_accepts_an_unstamped_server_and_cli(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        doctor, "source_identity", lambda: {"source_sha": None, "origin": "unknown", "dirty": None}
    )
    monkeypatch.setattr(
        doctor, "mcp_status",
        lambda url, auth, timeout: {"url": url, "server": {}, "tool_count": 2, "source_sha": None},
    )
    monkeypatch.setattr(doctor.metadata, "version", lambda name: "1.2.3")
    assert doctor.doctor_main(["--mcp-url", "http://127.0.0.1:1/mcp", "--mcp-authorization", ""]) == 0
    printed = capsys.readouterr()
    assert "FAIL" not in printed.err
    assert "cli   simplwincli 1.2.3, installed without a source stamp" in printed.out and "unknown" not in printed.out


class _Stub(BaseHTTPRequestHandler):
    tools = ["server_release_identity", "lint_program"]

    def log_message(self, *args) -> None:
        pass

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if "id" not in body:
            self.send_response(202)
            self.end_headers()
            return
        method = body["method"]
        if method == "initialize":
            result = {"serverInfo": {"name": "simplwin", "version": SHA}}
        elif method == "tools/list":
            result = {"tools": [{"name": n} for n in self.tools]}
        else:
            result = {"structuredContent": {"source_sha": SHA, "origin": "release-stamp"}}
        frame = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result})
        data = f"event: message\ndata: {frame}\n\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Mcp-Session-Id", "s1")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def stub_url():
    server = HTTPServer(("127.0.0.1", 0), _Stub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/mcp"
    server.shutdown()


def test_doctor_reads_tool_count_and_source(stub_url) -> None:
    status = doctor.mcp_status(stub_url, None)
    assert status["tool_count"] == 2
    assert status["source_sha"] == SHA


def test_doctor_fails_on_source_drift_and_unreachable(stub_url, monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        doctor,
        "source_identity",
        lambda: {"source_sha": "f" * 40, "origin": "release-stamp", "dirty": False},
    )
    assert doctor.doctor_main(["--mcp-url", stub_url, "--mcp-authorization", ""]) == 1
    assert "source differs" in capsys.readouterr().err
    assert doctor.doctor_main(["--mcp-url", "http://127.0.0.1:9/mcp", "--timeout", "1"]) == 1
    assert "mcp unhealthy" in capsys.readouterr().err


def test_doctor_passes_when_sources_and_count_agree(stub_url, monkeypatch) -> None:
    monkeypatch.setattr(
        doctor,
        "source_identity",
        lambda: {"source_sha": SHA, "origin": "release-stamp", "dirty": False},
    )
    assert doctor.doctor_main(
        ["--mcp-url", stub_url, "--mcp-authorization", "", "--expect-tools", "2"]
    ) == 0


def test_doctor_takes_its_endpoint_from_the_site_profile_only(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        doctor,
        "source_identity",
        lambda: {"source_sha": SHA, "origin": "release-stamp", "dirty": False},
    )
    monkeypatch.delenv("SIMPLWIN_SITE_PROFILE", raising=False)
    assert doctor.doctor_main(["--mcp-authorization", ""]) == 1
    assert "no MCP endpoint" in capsys.readouterr().err

    called = []
    monkeypatch.setattr(
        doctor,
        "mcp_status",
        lambda url, auth, timeout: called.append(url) or {"url": url, "server": {}, "tool_count": 2, "source_sha": SHA},
    )
    profile = tmp_path / "site.json"
    profile.write_text(json.dumps({
        "schema_version": "simplwin.site-profile/v1", "canonical_mcp_url": "https://mcp.example.com/mcp",
    }))
    monkeypatch.setenv("SIMPLWIN_SITE_PROFILE", str(profile))
    assert doctor.doctor_main(["--mcp-authorization", ""]) == 0
    assert doctor.doctor_main(["--mcp-url", "https://other.example.com/mcp", "--mcp-authorization", ""]) == 0
    assert called == ["https://mcp.example.com/mcp", "https://other.example.com/mcp"]
