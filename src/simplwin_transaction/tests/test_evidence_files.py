import hashlib
import os
import stat
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from simplwin_scenario.result import write_result
from simplwin_session import actor
from simplwin_transaction import service
from simplwin_transaction.attestation import write_attestation


def _writers():
    transcript = actor.new_transcript(actor.TargetKey("example.invalid", 22), operation="test", purpose="test")
    return [transcript.write, lambda path: write_attestation({}, path), lambda path: write_result({}, path)]


@pytest.mark.parametrize("writer", _writers())
@pytest.mark.parametrize("suffix", ("", ".sha256"))
def test_output_and_digest_are_never_replaced(tmp_path, writer, suffix):
    existing = tmp_path / ("run.json" + suffix)
    existing.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        writer(tmp_path / "run.json")
    assert existing.read_bytes() == b"keep"
    assert list(tmp_path.iterdir()) == [existing]


@pytest.mark.parametrize("writer", _writers())
def test_evidence_digest_covers_published_bytes(tmp_path, writer):
    path = tmp_path / "run.json"
    writer(path)
    sidecar = tmp_path / "run.json.sha256"
    assert sidecar.read_text().strip() == hashlib.sha256(path.read_bytes()).hexdigest()
    if os.name != "nt":
        for output in (path, sidecar):
            assert stat.S_IMODE(output.stat().st_mode) == 0o600


@pytest.mark.parametrize("kind", ("duplicate", "sidecar", "occupied", "not_directory"))
def test_output_collisions_refuse_before_credentials(tmp_path, monkeypatch, kind):
    output = tmp_path / "run.json"
    other = tmp_path / "transcript"
    if kind == "duplicate":
        other = output
    elif kind == "sidecar":
        other = tmp_path / "run.json.sha256"
    elif kind == "occupied":
        (tmp_path / "transcript.sha256").write_bytes(b"keep")
    else:
        other.write_bytes(b"keep")
        other = other / "file"
    mock = Mock()
    monkeypatch.setattr(service, "plan_transaction", mock)
    monkeypatch.setattr(service, "password_from_secret_ref", lambda ref: pytest.fail("read credentials"))
    with pytest.raises((ValueError, OSError, service.TransactionError)):
        service.execute_transaction(SimpleNamespace(preserve_to=tmp_path / "saved"), authorize_live=True,
                                    credential_ref="unused", transcript_path=other, result_path=output)
