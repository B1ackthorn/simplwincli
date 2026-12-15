"""Public release checks and local files created by the guides."""

from pathlib import Path
import re
import subprocess

import yaml


ROOT = Path(__file__).resolve().parents[1]


def test_release_waits_for_the_tagged_source_to_pass_ci() -> None:
    def workflow(name: str) -> dict:
        source = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
        return yaml.load(source, Loader=yaml.BaseLoader)

    ci = workflow("ci.yml")
    release = workflow("release.yml")
    assert "workflow_call" in ci["on"]
    assert "pull_request" in ci["on"]
    assert "**" in ci["on"]["push"]["branches"]
    jobs = release["jobs"]
    assert jobs["checks"]["uses"] == "./.github/workflows/ci.yml"
    assert "secrets" not in jobs["checks"]
    assert set(jobs["publish"]["needs"]) == {"build", "checks"}
    download = jobs["publish"]["steps"][0]
    assert download["uses"].startswith("actions/download-artifact@")
    assert download["with"]["digest-mismatch"] == "error"
    for flow in (ci, release):
        assert flow["permissions"] == {}
        for name, job in flow["jobs"].items():
            permission = "write" if name == "publish" and flow is release else "read"
            assert job["permissions"] == {"contents": permission}
            for step in job.get("steps", []):
                if "uses" in step:
                    assert re.fullmatch(r"actions/[a-z-]+@[a-f0-9]{40}", step["uses"])
                if step.get("uses", "").startswith("actions/checkout@"):
                    assert step["with"]["persist-credentials"] == "false"


def test_local_credentials_and_evidence_stay_out_of_git(tmp_path: Path) -> None:
    for name in (".gitignore", "src/mcp_server/.gitignore"):
        target = tmp_path / name
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes((ROOT / name).read_bytes())
    private = [
        "console.env", "known_hosts", "identity.json", "target.json", "load.json", "check.json",
        "try.json", "saved-1/receipt.json", "kept-1/bin/app.dll", "check-1.json", "load-result.json",
        "try-transcript.json.sha256", "try-attestation.json", "net472.zip", "net472/build/mscorlib.dll",
        "and-gate/Program/AndGate.smw", "and-gate-build/AndGate.lpz", "room-build/Room.lpz",
        "src/mcp_server/.env.local", "src/mcp_server/update-secrets/key", "src/mcp_server/socket/mcp.sock",
        "src/mcp_server/processor/console.env", "src/mcp_server/update-extraction/db",
    ]
    shipped = ["examples/and-gate/AndGate.smw", "src/mcp_server/.env.example", "src/mcp_server/known_hosts.empty"]
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    result = subprocess.run(
        ["git", "-c", "core.excludesFile=", "check-ignore", "-z", "--stdin"], cwd=tmp_path, check=True,
        input=("\0".join(private + shipped) + "\0").encode(), capture_output=True,
    )
    assert result.stdout == ("\0".join(private) + "\0").encode()
