# Agent setup

Use a full clone to connect Claude Code or Codex to the SimplWinCLI MCP server. The wheel contains the CLI. The commands below use a local stdio server.

First follow [First run](FIRST-RUN.md) until `simplwin doctor --local --store "$STORE"` is clean. If an agent does the setup, the user still runs `simplwin setup` in their own terminal, so the Master Installer password never reaches the agent.

## Register the server

From the clone root, with the virtual environment active and `STORE` set as in First run, set `INSTALL` to `~/.local/share/simplwin/crestron/current` or the folder you imported. Use absolute paths. Then run the line for your client:

```bash
mkdir -p programs
PY=$(python -c 'import sys; print(sys.executable)')
ROOT=$(python -c 'from pathlib import Path; print(Path.cwd().as_posix())')
server=("$ROOT/src/mcp_server/runtime.py" --programs-root "$ROOT/programs" --asset-store "$STORE"
        --output-root "$ROOT/outputs" --known-hosts "$ROOT/src/mcp_server/known_hosts.empty"
        --vendor-toolchain-root "$INSTALL")
claude mcp add --scope user simplwin -- "$PY" "${server[@]}" --transport stdio
codex mcp add simplwin -- "$PY" "${server[@]}" --transport stdio
```

The server reads jobs from `programs`. The empty known-hosts file supplies no trusted deployment keys. Its first start downloads locked dependencies, so it needs network access. A SIMPL+ build also needs `SIMPLWIN_NET472_REFERENCE_DIR` from First run in the server's environment, and a client may not pass on your shell's variables. Add the client's environment option to the line above, for example `--env SIMPLWIN_NET472_REFERENCE_DIR="$SIMPLWIN_NET472_REFERENCE_DIR"` right after `simplwin` in the `claude mcp add` line.

For HTTP instead, start `"$PY" "${server[@]}" --transport streamable-http`, register `http://127.0.0.1:8765/mcp` with your client, and check it with `simplwin doctor --mcp-url http://127.0.0.1:8765/mcp --mcp-authorization ""`.

In the client, call `server_connection_info` first. It lists the routes this server offers and why any is unavailable.

For CH5 panel work, copy `skills/ch5-touch-panel/` into the project's `.claude/skills/` (Claude Code) or `.agents/skills/` (Codex). The skill's example paths and commands are relative to the SimplWinCLI clone, so run them from its root.

## Authoring logic

Read `simpl://programming-standards` before editing. Follow the project's room names and existing layout.
[Start a new program](COMMON-TASKS.md#start-a-new-program) with `create_program_project`.
Use `organize_program` on a created or adopted project to [preview and save a layout](COMMON-TASKS.md#organize-logic).
For an edit intent, use the saved folder's handle in `"parent": {"ref":"original","handle":23}`.
Run structural `lint_program` and [check every missing connection](COMMON-TASKS.md#check-for-missing-connections).
Wire used joins. Prefix only intentional spares with `//`. Named `//` signals can still appear in the debugger.
Check `rule_set="organization"` separately. Rebuild and aim for 0 errors, 0 warnings and 0 notices.
Report the compiler counts you observed and say when IDE verification was unavailable.

## Rules for live work

Before loading a program, read [Load a program and check it](LOAD-AND-CHECK.md).

- The user handles credentials. Don't ask for them, read their files or echo them.
- Get the user's go-ahead before each deploy, program load, reboot or firmware change, before `transaction run`, and before driving a signal on a running program.
- Use `transaction_validate` before a lab trial. Trials refuse policies that require a locked digital truth table. For a production replacement, use `build_and_deploy_program` with the approved truth table.
- `build_and_deploy_program` and `deploy_program` plan by default. Show the operator the exact build, target, slot, checks and recovery plan. Supply `authorize_live=true` (CLI `--authorize-live`) only after approval, along with any required grant, actor ID or acknowledgments. Never infer approval from access to a tool.
- Check the returned state before any retry. If evidence or audit recording fails, the processor may still have changed.
- When `field_open` returns a host-key fingerprint, show it to the user and wait for their yes before passing it back as `accept_host_key`.
- Keep one session per processor. Stop after a refused login. Clients sharing a login ledger block that host, port and username for three hours. A different ledger cannot see the refusal.
