from __future__ import annotations

import json
import subprocess
import sys
import textwrap


from simpl_uploader._transport import (
    TRANSPORT_UNAVAILABLE_STAGE,
    TransportUnavailableError,
    UploadError,
    require_transport,
    transport_available,
)


_BLOCKER = textwrap.dedent(
    """
    import sys


    class _NoTransport:
        def find_spec(self, name, target=None, path=None):
            if name == "paramiko" or name.startswith("paramiko."):
                raise ImportError("No module named 'paramiko'")
            return None


    sys.meta_path.insert(0, _NoTransport())
    """
)


def _without_transport(program: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", _BLOCKER + program, *args],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=str(__import__("pathlib").Path(__file__).resolve().parents[3]),
    )


def test_the_refusal_is_an_upload_error_with_a_named_stage() -> None:
    error = TransportUnavailableError("No module named 'paramiko'")
    assert isinstance(error, UploadError)
    assert isinstance(error, RuntimeError)
    assert error.fail_stage == TRANSPORT_UNAVAILABLE_STAGE
    assert "requirements/requirements-product.lock" in error.fail_reason


def test_the_transport_is_available_in_this_environment() -> None:
    assert transport_available() is True
    assert require_transport().__name__ == "paramiko"


def test_the_deploy_domain_imports_with_no_transport_installed() -> None:
    completed = _without_transport(
        "import importlib, json;"
        "importlib.import_module('simpl_uploader.transaction_cli');"
        "print('imported')"
    )
    assert completed.returncode == 0, completed.stderr
    assert "imported" in completed.stdout


def test_opening_a_session_without_a_transport_refuses_by_name() -> None:
    completed = _without_transport(
        "import json;"
        "from simpl_uploader._ssh import open_ssh, UploadError\n"
        "try:\n"
        "    open_ssh('192.0.2.1', 'admin', 'pw', '/dev/null')\n"
        "except UploadError as exc:\n"
        "    print(json.dumps({'stage': exc.fail_stage, 'reason': exc.fail_reason}))\n"
    )
    assert completed.returncode == 0, completed.stderr
    refusal = json.loads(completed.stdout)
    assert refusal["stage"] == TRANSPORT_UNAVAILABLE_STAGE
    assert "paramiko>=5,<6" in refusal["reason"]


def test_the_deploy_cli_reports_the_refusal_as_a_stable_document() -> None:
    completed = _without_transport(
        "import os, sys;"
        "os.environ['SIMPLWIN_TEST_PW'] = 'x';"
        "from simpl_uploader.transaction_cli import main;"
        "sys.exit(main(['inspect', '--host', '192.0.2.1', '--user', 'admin',"
        " '--password-env', 'SIMPLWIN_TEST_PW',"
        " '--known-hosts', 'src/mcp_server/known_hosts.empty']))"
    )
    assert completed.returncode == 2
    report = json.loads(completed.stderr)
    assert report["schema_version"] == "simplwin.deploy-cli-error/v1"
    assert report["success"] is False
    assert report["fail_stage"] == TRANSPORT_UNAVAILABLE_STAGE
    assert "Traceback" not in completed.stderr
