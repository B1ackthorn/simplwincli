# SimplWinCLI MCP server

The MCP server and the `simplwin` CLI share program inspection, editing, build and processor operations: an AI agent
can read and edit SIMPL Windows programs, build them, load them onto processors and debug running ones. Management
commands such as `simplwin setup` have no MCP tools. Run the server over stdio for your own agent, or over HTTP for a
team.

`pip install .` does not install the server. Run it from a full clone with Python 3.12 or 3.13, after `simplwin setup`
has filled an asset store ([First run](../../docs/FIRST-RUN.md)).

## Run it locally

From the clone root, with your virtual environment active:

```sh
mkdir -p programs outputs
python src/mcp_server/runtime.py \
  --programs-root programs \
  --asset-store "$STORE" \
  --output-root outputs \
  --known-hosts src/mcp_server/known_hosts.empty \
  --vendor-toolchain-root ~/.local/share/simplwin/crestron/current \
  --transport streamable-http
```

`programs` holds the jobs the server may read, each `.smw` beside its inputs. `--vendor-toolchain-root` is the
Crestron installation: the `current` folder under `simplwin setup`'s `--crestron-home`, or the folder you imported.
The empty known-hosts file keeps deployment off.

The server listens on `http://127.0.0.1:8765/mcp` (`--bind-host`, `--bind-port`). Check it with:

```sh
simplwin doctor --mcp-url http://127.0.0.1:8765/mcp --mcp-authorization ""
```

For stdio, register the command in your client with `--transport stdio` and absolute paths, starting
`python /path/to/clone/src/mcp_server/runtime.py`; [Agent setup](../../docs/AGENT-SETUP.md) has examples. The first start
needs network access to install pinned dependencies, kept in the temporary directory or in
`SIMPLWIN_FASTMCP_ENV_PARENT`.

Then have the agent call `server_connection_info`: it lists the five routes (inspect, author, build, field,
deploy), why any cannot run, and what to call next.

## Run it for a team

### Docker Compose

Use a dedicated Linux host. Compose runs the server as UID 10001 and requires sign-in on the first start.
It publishes plain HTTP at `127.0.0.1:8765/mcp`. Put a TLS reverse proxy on the host for remote clients.
The updater and public sandbox are optional, separate profiles.

For a new installation, start in `src/mcp_server/`. If you already run the server, keep your grant store, audit
chain, discovery key and generation floor. Point the directory settings in `.env` at that state.

```sh
umask 077
cp .env.example .env
D=/srv/simplwin-mcp
sudo install -d -m 700 -o 10001 -g 10001 "$D/access" "$D/audit" "$D/identity" "$D/processor" "$D/field" outputs
mkdir -p programs assets crestron catalogs lessons site
sudo python3 -I - "$D/identity/discovery-identity.json" <<'PY'
import base64, json, os, secrets, sys
os.umask(0o077)
with open(sys.argv[1], "x") as out:
    key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
    json.dump({"schema_version": "simplwin.mcp-discovery-identity/v1", "generation": 1,
               "active": "gen1", "keys": {"gen1": {"status": "active", "generation": 1,
                                                   "secret_base64": key}}}, out)
    os.fchown(out.fileno(), 10001, 10001)
PY
SIMPLWIN_SOURCE_SHA=$(git rev-parse HEAD) docker compose build simpl-mcp
```

Put the programs the team may read in `programs/`. Populate `assets/` and `crestron/` with
[`simplwin setup`](../../docs/FIRST-RUN.md) on the host using `--store "$PWD/assets" --crestron-home "$PWD/crestron"`.
For builds, set `SIMPLWIN_NET472_REFERENCE_DIR` to the host folder containing the reference pack's `mscorlib.dll`.
Make the input folders readable by UID 10001. The server mounts them read-only.

The server account must own the credential stores, discovery key and audit file. For existing files use
mode 0600 on Linux or macOS. On Windows allow only the account, SYSTEM and Administrators. Keep the original
audit log when changing permissions so the next record can verify the chain.

Mint one credential per person or agent. Change the subject, corpus prefix and output namespace to suit the job.
Save the credential in a private client secret store when it is printed. Only the hash is kept on the server.

```sh
docker compose run --rm access-cli mint --subject agent@example.com \
  --operation read --corpus Site/Building --output-namespace agent --ttl-days 7
docker compose up -d simpl-mcp
docker compose exec simpl-mcp python -m mcp_server.healthcheck
```

Use the HTTPS URL ending in `/mcp`. Send the credential in the `Authorization` header with the `Bearer` scheme.
The server reports the source commit through `server_release_identity` when built with `SIMPLWIN_SOURCE_SHA`.

### Sign-in

Grant only the operations needed. `read`, `edit-build`, `bench-live` (load and debug) and `field-live`
are independent. `--corpus` names a prefix under the programs root. A private login with `read` and
`--corpus '*'` can also read local lessons and site naming conventions. For SIMPL slot access use
`--target 192.0.2.10:1`. Revoke a credential by its printed handle
with `docker compose run --rm access-cli revoke "$handle"`. The next request checks the store again.

Without Docker, run `runtime.py` as an unprivileged account. For a network bind, set
`SIMPLWIN_MCP_ACCESS_MODE=authenticated`, the tokens, audience, audit and both discovery variables shown in
`.env.example`. Use host paths and create the identity as the account running the server. Manage access from
the clone root with `PYTHONPATH=src python -m mcp_server.access.cli --store "$SIMPLWIN_MCP_ACCESS_TOKENS"`
followed by the same `mint`, `list` or `revoke` arguments. Supply `--audit` before `verify` and `--basic`
before a `basic-*` command.

For HTTP Basic clients, set `SIMPLWIN_MCP_ACCESS_BASIC=/run/simplwin-access/basic.json` and bind a username to a
credential. Set `handle` to the minted handle and `pw` to the absolute path of the operator's password file.

```sh
sudo chmod 600 "$pw"
sudo chown 10001:10001 "$pw"
docker compose run --rm -v "$pw:/run/secret-pw:ro" access-cli \
  basic-set --username operator --handle "$handle" --password-file /run/secret-pw
```

Keep the discovery key stable across restarts and replicas. To rotate, add the next generation as `active`,
mark the old one `retiring` and restart. After clients refresh their handles, remove the old generation and
raise `SIMPLWIN_MCP_DISCOVERY_MIN_GENERATION`. Back up that minimum separately.

### Optional profiles

- The updater runs with `docker compose --profile updater up -d simpl-mcp-updater`. Give UID 10001 write
  access to `assets/` and `crestron/`. Place owner-only files `crestron/master-installer-username` and
  `crestron/master-installer-password` under `SIMPLWIN_UPDATE_SECRETS_DIR`. On a new `include4.dat`, supply
  the compiled program and work folder from [First run](../../docs/FIRST-RUN.md) in `update-extraction/`
  and set `SIMPLWIN_UPDATE_PROGRAMS` and `SIMPLWIN_UPDATE_EXTRACTIONS` as shown in `.env.example`.
- The `public-sandbox` profile uses a Unix socket and has networking disabled. Under `SIMPLWIN_SANDBOX_DIR`
  provision a separate `identity/discovery-identity.json`, `site/profile.json` with a dedicated sandbox login,
  `programs/`, `assets/`, `crestron/`, and writable `outputs/` and `audit/`. Set
  `SIMPLWIN_MCP_ACCESS_SANDBOX_CORPUS` explicitly. Share the socket directory with the reverse proxy.
  All sandbox users share one output namespace. Use only material cleared for everyone with this login.

## Field and deploy routes

For Compose, put an owner-only `console.env` in `SIMPLWIN_PROCESSOR_DIR`, owned by UID 10001.
Set `SIMPLWIN_CREDENTIAL_ENV_FILE=/run/simplwin-processor/console.env` in `.env` and recreate the server.
Local launchers accept `--credential-env-file`. The file contains one `CRESTRON_USER=` and one
`CRESTRON_PASS=` line. On POSIX use mode 0600. On Windows restrict access to your account, SYSTEM and
Administrators. Keep secrets out of Compose variables, client arguments and Git.

### Field sessions

A field session reads and drives named signals on a running processor without a build or deployment. On site,
register a field-only stdio server on a computer on the processor's LAN:

```sh
python /path/to/clone/src/mcp_server/field_runtime.py --programs-root /path/to/job --direct \
  --credential-env-file /path/to/crestron.env
```

The programs root must hold the running program's `.smw` and `.sig`. `--field-hosts` narrows the hosts it may open
(default: this computer's subnets), and `--proxy HOST:PORT` with `--nodes` goes through a SOCKS5 proxy instead of
`--direct`. The first `field_open` to a processor returns its host-key fingerprint; confirm it and pass it back as
`accept_host_key`.

For HTTP, enable `SIMPLWIN_FIELD_ENABLED=1` and prepare a writable `known_hosts` in
`SIMPLWIN_FIELD_DIR`. Set `SIMPLWIN_FIELD_ALLOW_DIRECT=1` with `SIMPLWIN_FIELD_HOSTS` or select
`SIMPLWIN_FIELD_PROXY` and `SIMPLWIN_FIELD_NODES`. The server checks its direct host scope even for
authenticated callers. `SIMPLWIN_FIELD_ONLY=1` limits the tools to field access and inspection.

Field-only password sign-in requires `SIMPLWIN_FIELD_CORPUS` and `SIMPLWIN_FIELD_TARGETS`, for example
`[{"host":"processor.example","slots":[1]}]`. For OAuth put the same list in the private configuration's
`targets` field alongside `corpus`, `allowed_user_ids`, `issuer`, `base_url`, `client_id` and `client_secret`.
All operators using that sign-in share this scope. Wildcard hosts are refused. Field passwords remain valid
until removed. Regular HTTP Basic bindings inherit the linked credential's expiry and revocation.

Get operator approval before driving a signal. A field stimulus needs both `authorize_live=true` and
`acknowledge_unverified_source=true`. Read the restoration result before retrying.

### Crestron Home logs

`field_home_log` uses the field route, host pin and server credential. `home_log_read(call_id=...)`
pages the private capture without reconnecting. The log covers the whole processor. A SIMPL slot grant
or wildcard host alone grants no Home log access.

Pass `kinds=["timeline"]` to see buttons, schedules, macros, scenes, errors and trace records together.
Use `kinds=["trace"]` for event logic, IF results, operations, room changes and callbacks alone.
In private, `trace_details=true` adds names, IF values and route arguments.
For a saved console transcript, use `home_log_read(path="2026-01-02.log", console=true)`.

Set `watch_seconds` on `field_home_log` to follow new lines for 1–60 seconds. It starts
no subscriptions and returns one report at the end. Home may write events in batches.
A quiet log cannot rule out activity. Timing alone cannot identify the caller or prove
a device responded. [Watch and replay examples](../../docs/COMMON-TASKS.md#watch-a-home-log).

For an authenticated Home operator, grant `read` and `field-live` with `--target 192.0.2.10:home-logs`.
The equivalent target in a field grant is `{"host":"192.0.2.10","slots":[],"home_logs":true}`.
That target grants no SIMPL slots. Use `--target 192.0.2.10:1,home-logs` to grant both.

By default, live reads use only SFTP. To permit one filtered console log request on the same connection,
grant `--target 192.0.2.10:home-logs,home-log-refresh` or set `"home_log_refresh":true` alongside
`"home_logs":true` for that host. Check `server_connection_info.targets` before using `refresh_log=true`.
It requires an authenticated grant and existing Program 0 command support. The tool never turns that support
on. The request runs before a current log snapshot or the last watch poll. An acknowledgement cannot
guarantee that Home has written every event.

[Read Crestron Home logs](../../docs/COMMON-TASKS.md#read-crestron-home-logs) gives examples.

### Crestron Home Setup maps

`home_map_read` finds what is configured to run a scene, or what a button runs, in a
[map recorded by hand](../../docs/COMMON-TASKS.md#search-a-crestron-home-setup-map). `home_map_diff` compares two maps.
Put the maps under the programs root. Both tools need only `read` and contact no processor. The caller's corpus
grant must cover each map, including both sides of a comparison. On Windows the server checks the
opened file and each directory under the programs root for links and junctions.

### Deploy

Loading a program needs the processor login, the processor in `SIMPL_BENCH_ALLOWLIST` (`--bench-allowlist`) and its
pinned host key in `SIMPL_KNOWN_HOSTS_FILE` (`--known-hosts`); without all three, deployment refuses.
`SIMPL_TARGET_POLICIES` (`--target-policies`) binds each processor to a JSON policy under the programs root listing
its allowed slots, and withdraws the raw console and stimulus tools. `SIMPLWIN_TARGET_ROUTES` (`--target-routes`)
reaches processors through a SOCKS5 proxy (`HOST=socks5://NODE@PROXY:PORT`).

The two deployment tools plan by default. Check the host, slot, package and recovery program with the
operator before setting `authorize_live=true`. Restores, transaction runs, scenario runs, live stimuli and
raw console commands also need that flag. It records the caller's choice. The operator still controls
who receives live authority. See [Load and check](../../docs/LOAD-AND-CHECK.md).

## Programming standards

The authoring route points to `simpl://programming-standards`. Its [layout examples](../../docs/COMMON-TASKS.md#organize-logic)
apply to `organize_program` as well as the CLI. Use a project from `create_program_project` or
`adopt_program_project` in your output namespace. Saving requires `edit-build` access, the preview's
`plan_sha256`, a new `output_name` and `authorize_write=true`. The source stays unchanged.

`create_program_project` [starts a new program](../../docs/COMMON-TASKS.md#start-a-new-program). To build an edit, use the lock for that revision.

1. Pass the returned `manifest` and `lock` to the draft and apply tools. Apply saves a separate `.smw` in
   your outputs and leaves the project unchanged.
2. Call `adopt_program_project` with the `program` that `create_program_project` returned, the saved `.smw`
   as `entrypoint_source` and a new `output_name`. Repeat any `library_entries`.
3. Pass the `manifest` and `lock` from that adoption to `compile_native_project`. Use them for the next edit
   too, then repeat step 2 with the same `program`.

For an existing job, use the original `program` with its modules in step 2. Keep the original as the base
even after organizing or bundling a project, since those copies may lack external modules. For files in
your outputs, `program` must be the unchanged entry point of a locked project.

Pass `manifest`, `lock` and `program` exactly as returned. A relative path such as
`room/simplwin.project.json` is tried under the programs root first, so it can open another job with the
same folder name.

`program_inspection_page`, `read_program`, `read_symbol`, `trace_signal` and `resolve_signal` need a
`discover_programs` handle or a path under the programs root. For a project in your outputs, list Logic
symbols with `organize_program` or read the `.smw` with `read_output_artifact`.

Run structural `lint_program` to [check for missing connections](../../docs/COMMON-TASKS.md#check-for-missing-connections).
For a program in your outputs, also pass its `project_manifest` and `project_lock`. After adoption, `program`
is the returned `project_root` joined with `entrypoint`. Only mark confirmed single-pin spares with
`spare_signals`. Named `//` signals can still be found with `resolve_signal` when they appear in the
program's `.sig`.

For a team, set `programming_standards` in the JSON file selected by `SIMPLWIN_SITE_PROFILE`.
Use `naming_conventions` for `simpl://naming-conventions`. Each field accepts up to 8192 UTF-8 bytes of
plain text with LF line breaks. These resources require full corpus read access on authenticated servers.
Keep private conventions in the site profile.

## Configuration and security

- Compose passes each service only its listed settings. The server and updater have separate networks.
  `TAILNET_IP` and `SIMPL_MCP_HOST_PORT` set the published address. Keep the default loopback binding for
  a host reverse proxy. An unauthenticated local listener trusts every process that can reach it.
- `SIMPLWIN_MCP_DIAGNOSTICS` selects a private request log. The `SIMPLWIN_MCP_PROGRAMMING_ENDPOINT`,
  `SIMPLWIN_MCP_FIELD_ENDPOINT` and `SIMPLWIN_MCP_BUILD_ENDPOINT` URLs point clients to other servers.
- The server reads `lessons/` through `SIMPLWIN_LESSONS_HOST_DIR`. Set `SIMPLWIN_LESSONS_DIR` on the host to
  the same folder to publish a lesson with `simplwin lessons add`.
- Authenticated live tools write a start record before dispatch and a linked outcome afterwards. A broken
  audit chain blocks dispatch. If only a start record exists or the server reports `MCPA-AUDIT-INCOMPLETE`,
  check the processor state and saved records before any retry. Leave the audit log intact.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `MCPA-ACCESS-NOT-CONFIGURED` at startup | Configure sign-in for a network bind. Check the tokens, audience, audit and discovery settings. |
| `MCPD-IDENTITY-NOT-CONFIGURED` or `MCPD-IDENTITY-PERMISSIVE-MODE` | Set both discovery variables; the key file must be mode 0600. |
| Container unhealthy | Run the healthcheck. `asset_store_readable` false: the store is not set up. `output_mount_writable` false: UID 10001 cannot write `outputs/`. |
| Every call refused with `MCPA-STORE-UNAVAILABLE` | The server cannot read the credential store; mint through `access-cli` so UID 10001 owns it. |
| Build route: `ROUTE-CRESTRON-DATABASE-NOT-INSTALLED` | No Crestron installation matches the store. Run `simplwin setup` or read `docker compose logs simpl-mcp-updater`. Restart a `runtime.py` server after `simplwin update`. |
| Deploy route: `ROUTE-LIVE-TARGET-NOT-CONFIGURED` | `SIMPL_BENCH_ALLOWLIST` is empty. |
| Field route: `ROUTE-FIELD-NOT-ENABLED` or `ROUTE-FIELD-LOGIN-NOT-CONFIGURED` | Set `SIMPLWIN_FIELD_ENABLED=1` or the processor login. |
| A route shows `ROUTE-ACCESS-NOT-GRANTED` | The credential lacks that operation. |
| The agent reports a missing tool | `server_connection_info(client_tools=[...])` names what the client lacks. |
| A call failed | If it carries a `call_id` (`terminal.call_id`, or the `[call_id ...]` suffix), pass it to `explain_call`; otherwise read the refusal and `server_connection_info`. |
