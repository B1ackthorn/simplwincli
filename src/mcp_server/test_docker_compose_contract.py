"""Line-oriented checks of `docker-compose.yml`; the repository carries no YAML dependency."""

from __future__ import annotations

import re
import shlex
from pathlib import Path, PurePosixPath

from simplwin_session.auth_ledger import AccountKey, AuthLedger, LEDGER_ENV_VAR

COMPOSE = Path(__file__).resolve().parent / "docker-compose.yml"
TEXT = COMPOSE.read_text(encoding="utf-8")
LINES = TEXT.splitlines()


def _service_block(name: str) -> list[str]:
    header = f"  {name}:"
    start = next(i for i, line in enumerate(LINES) if line == header)
    end = len(LINES)
    for i in range(start + 1, len(LINES)):
        line = LINES[i]
        if line.strip() and not line.startswith("   "):
            end = i
            break
    return LINES[start:end]


SIMPL_MCP = _service_block("simpl-mcp")
ACCESS_CLI = _service_block("access-cli")
README = COMPOSE.with_name("README.md").read_text(encoding="utf-8")
STATE_ROOT = "/srv/simplwin-mcp"


def _image_line(block: list[str]) -> str:
    return next(line.strip() for line in block if line.strip().startswith("image:"))


def test_mcp_transport_is_a_substitution_not_a_bare_literal():
    """A deployment can select its transport without changing the image."""

    (line,) = [
        line.strip() for line in SIMPL_MCP if line.strip().startswith("MCP_TRANSPORT:")
    ]
    assert line == 'MCP_TRANSPORT: "${MCP_TRANSPORT:-streamable-http}"', line


def test_the_runtime_services_access_dir_mount_is_still_read_only():
    (line,) = [
        line.strip()
        for line in SIMPL_MCP
        if "SIMPLWIN_MCP_ACCESS_DIR" in line and "/run/simplwin-access" in line
    ]
    assert line.rstrip('"').endswith(":ro"), line


def test_access_cli_service_reuses_the_runtime_image_with_no_build_of_its_own():
    assert _image_line(ACCESS_CLI) == _image_line(SIMPL_MCP)
    assert not any(line.strip() == "build:" for line in ACCESS_CLI)


def test_access_cli_service_is_never_started_by_up():
    assert any(line.strip() == "profiles:" for line in ACCESS_CLI)
    assert any(line.strip() == "- access-cli" for line in ACCESS_CLI)


def test_access_cli_service_publishes_no_port():
    assert not any(re.match(r"\s*ports:\s*$", line) for line in ACCESS_CLI)


def test_access_cli_service_has_no_network():
    assert any(line.strip() == 'network_mode: "none"' for line in ACCESS_CLI)
    assert not any(line.strip() == "networks:" for line in ACCESS_CLI)


def test_access_cli_service_can_write_the_store_but_only_read_the_audit_chain():
    access_line = next(
        line.strip()
        for line in ACCESS_CLI
        if "SIMPLWIN_MCP_ACCESS_DIR" in line and "/run/simplwin-access" in line
    )
    audit_line = next(
        line.strip()
        for line in ACCESS_CLI
        if "SIMPLWIN_MCP_AUDIT_DIR" in line and "/audit" in line
    )
    assert not access_line.rstrip('"').endswith(":ro"), access_line
    assert audit_line.rstrip('"').endswith(":ro"), audit_line


def test_access_cli_service_matches_the_runtimes_own_container_paths():
    entrypoint_text = "\n".join(ACCESS_CLI)
    assert "/run/simplwin-access/grants.json" in entrypoint_text
    assert "/audit/access.jsonl" in entrypoint_text
    assert any(
        "/run/simplwin-access" in line and ":/run/simplwin-access" in line
        for line in ACCESS_CLI
    )
    assert any(":/audit:ro" in line for line in ACCESS_CLI)


def test_access_cli_service_carries_the_same_hardening_as_the_runtime():
    for flag in ("read_only: true", "- ALL", "- no-new-privileges:true"):
        assert any(line.strip() == flag for line in ACCESS_CLI), flag


def test_access_cli_service_has_no_restart_policy():
    assert not any(line.strip().startswith("restart:") for line in ACCESS_CLI)


def test_the_discovery_identity_mount_is_read_only():
    (line,) = [
        line.strip()
        for line in SIMPL_MCP
        if "SIMPLWIN_MCP_DISCOVERY_DIR" in line and "/run/simplwin-identity" in line
    ]
    assert line.rstrip('"').endswith(":ro"), line


def test_mounted_identity_is_required_from_the_first_start():
    text = "\n".join(SIMPL_MCP)
    assert 'SIMPLWIN_MCP_DISCOVERY_IDENTITY:-/run/simplwin-identity/discovery-identity.json' in text
    assert 'SIMPLWIN_MCP_DISCOVERY_MIN_GENERATION:-1' in text


def test_the_credential_operator_cli_cannot_read_the_discovery_secret():
    assert not any("simplwin-identity" in line for line in ACCESS_CLI)
    assert not any("SIMPLWIN_MCP_DISCOVERY" in line for line in ACCESS_CLI)


PUBLIC_SANDBOX = _service_block("simpl-mcp-public-sandbox")
SANDBOX_ROOT = "${SIMPLWIN_SANDBOX_DIR:-/srv/simplwin-mcp/sandbox}"
UPDATER = _service_block("simpl-mcp-updater")
HOME_MOUNT = "${SIMPLWIN_CRESTRON_HOME_DIR:-./crestron}"


def _mounts(block: list[str], target: str) -> list[str]:
    return [line.strip().strip("-").strip().strip('"') for line in block
            if line.strip().startswith("- ") and f":{target}" in line]


def test_every_server_mounts_the_crestron_home_read_only_where_the_updater_records_it():
    assert _mounts(UPDATER, "/crestron") == [f"{HOME_MOUNT}:/crestron"]
    for block, home in ((SIMPL_MCP, HOME_MOUNT), (PUBLIC_SANDBOX, SANDBOX_ROOT + "/crestron")):
        assert _mounts(block, "/crestron") == [f"{home}:/crestron:ro"]
        assert any(line.strip() == "SIMPLWIN_CRESTRON_HOME: /crestron" for line in block)
    assert not any("/crestron" in line for line in ACCESS_CLI)


def test_the_servers_follow_the_promoted_toolchain():
    for block in (SIMPL_MCP, PUBLIC_SANDBOX, UPDATER):
        assert not any("SIMPL_VENDOR_TOOLCHAIN_ROOT" in line for line in block if not line.strip().startswith("#"))


def test_the_asset_store_is_written_only_by_the_updater():
    assert _mounts(SIMPL_MCP, "/assets") == ["${SIMPLWIN_ASSET_STORE_DIR:-./assets}:/assets:ro"]
    assert _mounts(PUBLIC_SANDBOX, "/assets") == [f"{SANDBOX_ROOT}/assets:/assets:ro"]
    assert _mounts(UPDATER, "/assets") == ["${SIMPLWIN_ASSET_STORE_DIR:-./assets}:/assets"]


def test_host_state_defaults_agree_with_the_env_example_for_every_mount():
    example = COMPOSE.with_name(".env.example").read_text(encoding="utf-8").splitlines()
    for setting, folder, target, server_mode, cli_mode in (
        ("SIMPLWIN_MCP_ACCESS_DIR", "access", "/run/simplwin-access", ":ro", ""),
        ("SIMPLWIN_MCP_AUDIT_DIR", "audit", "/audit", "", ":ro"),
        ("SIMPLWIN_MCP_DISCOVERY_DIR", "identity", "/run/simplwin-identity", ":ro", None),
    ):
        host = f"{STATE_ROOT}/{folder}"
        assert f"{setting}={host}" in example
        mount = f"${{{setting}:-{host}}}:{target}"
        assert _mounts(SIMPL_MCP, target) == [mount + server_mode]
        assert mount not in "\n".join(PUBLIC_SANDBOX)
        assert _mounts(ACCESS_CLI, target) == ([] if cli_mode is None else [mount + cli_mode])


def test_host_bootstrap_provisions_private_state_before_compose_starts():
    setup = README.split("cp .env.example .env\n", 1)[1].split("docker compose up", 1)[0]
    assert f"D={STATE_ROOT}" in setup.splitlines()
    assert 'sudo install -d -m 700 -o 10001 -g 10001' in setup
    for name in ("access", "audit", "identity", "processor", "field"):
        assert f'"$D/{name}"' in setup
    assert "discovery-identity.json" in setup
    assert "docker compose run --rm access-cli mint" in setup


def test_processor_login_ledger_persists_in_the_writable_audit_mount(tmp_path, monkeypatch):
    key = AccountKey("processor.invalid", 22, "operator")
    (line,) = (line.strip() for line in SIMPL_MCP if line.strip().startswith(f"{LEDGER_ENV_VAR}:"))
    directory = PurePosixPath(line.split(": ", 1)[1])
    host, target = _mounts(SIMPL_MCP, "/audit")[0].rsplit(":", 1)
    assert host == "${SIMPLWIN_MCP_AUDIT_DIR:-/srv/simplwin-mcp/audit}" and target == "/audit"
    ledger_dir = tmp_path / directory.relative_to(target)
    monkeypatch.setenv(LEDGER_ENV_VAR, str(ledger_dir))
    for _ in range(2):
        ledger = AuthLedger()
        assert ledger.directory == ledger_dir
        ledger.admit(key, operation="compose-test").settle("authenticated")
    assert ledger.path(key).is_file()
    assert [a["outcome"] for a in AuthLedger().status(key)["attempts"]] == ["authenticated"] * 2


def test_basic_set_mounts_the_owner_only_password_prepared_for_the_image_user():
    example = README.split('sudo chmod 600 "$pw"', 1)[1].split("\n```", 1)[0]
    chown, run = example.strip().replace("\\\n", "").splitlines()
    assert shlex.split(chown) == ["sudo", "chown", "10001:10001", "$pw"]
    args = shlex.split(run)
    assert args[args.index("-v") + 1] == "$pw:/run/secret-pw:ro"
    assert args[args.index("--password-file") + 1] == "/run/secret-pw"
    assert "basic-set" in args and "--user" not in args


def test_service_settings_and_credentials_are_separate():
    assert "env_file:" not in TEXT
    assert "external: true" not in TEXT
    for block in (SIMPL_MCP, PUBLIC_SANDBOX):
        text = "\n".join(block)
        assert "SIMPLWIN_MCP_ACCESS_MODE: authenticated" in text
        assert 'SIMPLWIN_MCP_REQUIRE_ACCESS: "1"' in text
        assert "SIMPLWIN_UPDATE_SECRETS_DIR" not in text
        assert "SIMPLWIN_CRESTRON_MASTER_INSTALLER" not in text
        assert _mounts(block, "/net472") == ["${SIMPLWIN_NET472_REFERENCE_DIR:-./net472}:/net472:ro"]
    assert "CRESTRON_PASS" not in TEXT
    assert "/run/simplwin-processor:ro" in "\n".join(SIMPL_MCP)
    assert "SIMPLWIN_MCP_ACCESS_SANDBOX" not in "\n".join(SIMPL_MCP)
    for block in (UPDATER, PUBLIC_SANDBOX):
        text = "\n".join(block)
        assert "SIMPLWIN_CREDENTIAL_ENV_FILE" not in text
        assert "SIMPLWIN_PROCESSOR_DIR" not in text
        assert "SIMPLWIN_MCP_ACCESS_BASIC" not in text
        assert "SIMPLWIN_MCP_ACCESS_DIR" not in text
    assert "/run/simplwin-update-secrets:ro" in "\n".join(UPDATER)
    assert 'profiles: ["updater"]' in "\n".join(UPDATER)


def test_public_profile_is_offline_and_keeps_its_own_state():
    assert 'network_mode: "none"' in "\n".join(PUBLIC_SANDBOX)
    for target in ("/assets", "/programs", "/crestron", "/outputs", "/audit", "/run/simplwin-site", "/run/simplwin-identity"):
        mount, = _mounts(PUBLIC_SANDBOX, target)
        assert mount.startswith(SANDBOX_ROOT + "/")
    assert not _mounts(PUBLIC_SANDBOX, "/lessons")
    assert not _mounts(PUBLIC_SANDBOX, "/run/simplwin-access")


def test_both_base_images_have_content_digests():
    text = COMPOSE.with_name("Dockerfile").read_text()
    assert len(re.findall(r"@sha256:[a-f0-9]{64}\b", text)) == 2
    assert "SIMPLWIN_MCP_ACCESS_MODE=authenticated" in text
    assert "SIMPLWIN_NET472_REFERENCE_DIR=/net472" in text
