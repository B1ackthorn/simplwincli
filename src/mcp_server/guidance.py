"""First-use guidance generated from one description of what a connection can do."""

from __future__ import annotations

import os
import re
from typing import Any, Collection, Mapping

from simplwin_controller.site_profile import load_site_profile

_SITE = load_site_profile()

INVENTORY_SCHEMA = "simplwin.mcp-client-inventory/v1"
MAX_INSTRUCTION_BYTES = 4096
LESSONS_INSTRUCTION = (
    "Read simpl://lessons before troubleshooting and record a lesson with simplwin lessons add "
    "when you learn something non-obvious. The CLI and this server share lessons only when "
    "SIMPLWIN_LESSONS_DIR points both at one folder."
)
FALLBACK_INSTRUCTIONS = (
    "SimplWinCLI: call server_connection_info first for this connection's routes, "
    "then read resource simpl://start."
) + " " + LESSONS_INSTRUCTION
MAX_CLIENT_TOOLS = 512

NOT_IN_PROFILE = "ROUTE-NOT-IN-PROFILE"
ACCESS_NOT_GRANTED = "ROUTE-ACCESS-NOT-GRANTED"
PROGRAMS_NOT_MOUNTED = "ROUTE-PROGRAMS-NOT-MOUNTED"
CRESTRON_DATABASE_MISSING = "ROUTE-CRESTRON-DATABASE-NOT-INSTALLED"
FIELD_NOT_ENABLED = "ROUTE-FIELD-NOT-ENABLED"
FIELD_LOGIN_MISSING = "ROUTE-FIELD-LOGIN-NOT-CONFIGURED"
LIVE_TARGET_MISSING = "ROUTE-LIVE-TARGET-NOT-CONFIGURED"

ROUTES: dict[str, dict[str, Any]] = {
    "inspect": {
        "purpose": "Read a program: structure, modules, signals and configuration.",
        "operation": "read",
        "tools": (
            "discover_programs", "program_inspection_page", "describe_program", "read_program",
            "read_symbol", "search_signals", "resolve_signal", "trace_signal",
            "program_config_report", "device_endpoints", "lint_program", "home_log_read",
            "home_map_read", "home_map_diff",
        ),
        "use": (
            (("discover_programs",), "discover_programs(query=<job name>) returns handles for "
             "programs in this server's corpus. A file on your own computer is not visible here."),
            (("program_inspection_page",), "program_inspection_page gives bounded summaries."),
            (("read_program", "trace_signal"), "read_program reads a subtree and trace_signal "
             "walks a signal."),
            (("home_log_read",), "home_log_read(path) filters saved Crestron Home logs."),
            (("home_map_read", "home_map_diff"), "home_map_read(path, view) shows configured callers and "
             "actions in a hand-recorded Home Setup map. home_map_diff compares two maps."),
        ),
    },
    "author": {
        "purpose": "Reuse catalog parts and edit a program.",
        "operation": "edit-build",
        "tools": (
            "catalog_library_search", "catalog_library_describe", "create_program_project", "adopt_program_project",
            "catalog_search_stock_symbol", "draft_device_tree_edit", "apply_device_tree_edit",
            "draft_program_edit_intent", "apply_program_edit_intent", "bundle_program_edit_intent",
            "plan_room_template", "apply_room_template", "organize_program",
        ),
        "use": (
            (("organize_program",), "Read simpl://programming-standards before authoring logic."),
            (("create_program_project",), "For a new program use create_program_project(model, output_name, authorize_write=true)."),
            (("adopt_program_project",), "adopt_program_project(program, output_name) locks a copy "
             "with its own modules and the stock symbols."),
            (("catalog_search_stock_symbol",), "catalog_search_stock_symbol gives the canonical_name "
             "(or-2) an edit's query takes."),
            (("catalog_library_search", "adopt_program_project", "draft_device_tree_edit"),
             "Pass library_entries only to insert a catalog_library_search part: a device with "
             "draft_device_tree_edit, a module with insert-module."),
            (("draft_program_edit_intent", "apply_program_edit_intent", "bundle_program_edit_intent"),
             "draft_program_edit_intent, then apply_program_edit_intent to publish only the edited "
             ".smw, or bundle_program_edit_intent to apply, build once and publish a bundle with "
             "the built artifacts."),
            (("apply_device_tree_edit", "adopt_program_project"), "Apply the whole batch with the draft/apply "
             "edit tools. Before building, adopt the original program again with the saved .smw as "
             "entrypoint_source."),
            ((), "Prefer stock symbols and existing modules to new SIMPL+."),
        ),
    },
    "build": {
        "purpose": "Compile a locked project natively on the table route.",
        "operation": "edit-build",
        "tools": (
            "compile_native_project", "compile_native_candidate", "prepare_managed_inputs",
            "prepare_ir_inputs", "create_program_archive",
        ),
        "use": (
            (("compile_native_project",), "compile_native_project builds the locked project whose manifest "
             "and lock you pass. Use the exact paths returned for the current revision."),
            (("compile_native_candidate",), "compile_native_candidate rebuilds a bundle from "
             "bundle_program_edit_intent."),
            (("create_program_archive",), "create_program_archive writes an editable SIMPL Windows "
             "ZIP and a separate .smw.ASV recovery copy. Pass build_result_path to include a current build."),
        ),
    },
    "field": {
        "purpose": "Debug a running SIMPL program or read Crestron Home logs.",
        "operation": "field-live",
        "tools": ("field_open", "field_probe", "field_close", "field_home_log"),
        "use": (
            (("field_open", "field_probe", "field_close"), "field_open(host, slot, program[, node]) "
             "with the running program's SMW and SIG, then field_probe(read=[...]) on that "
             "session, then field_close. No compile, upload, project lock or deployment record "
             "is needed."),
            (("field_home_log",), "For Home use field_home_log(host[, node]) once, then page the "
             "saved log by call_id. No program or slot is needed."),
        ),
    },
    "deploy": {
        "purpose": "Load a published build on an authorized target and verify it.",
        "operation": "bench-live",
        "tools": (
            "inspect_target_route", "build_and_deploy_program", "deploy_program", "scenario_probe",
            "scenario_run", "transaction_run", "restore_rollback", "bench_health",
            "diagnose_processor",
        ),
        "use": (
            ((), "Plan the exact build on an allowed target. Show the operator the slot and "
             "rollback plan. Only set authorize_live=true after approval for that load. "
             "Verify the affected function."),
        ),
    },
}

_REFERENCE = re.compile(r"`([a-z][a-z0-9_]*)\(")


def endpoints() -> dict[str, str]:
    """The build endpoint has no default; it is named only when the operator configures it."""

    return {
        "programming": os.environ.get("SIMPLWIN_MCP_PROGRAMMING_ENDPOINT", "").strip()
        or _SITE.canonical_mcp_url or "",
        "field": os.environ.get("SIMPLWIN_MCP_FIELD_ENDPOINT", "").strip()
        or _SITE.field_mcp_url or "",
        "build": os.environ.get("SIMPLWIN_MCP_BUILD_ENDPOINT", "").strip(),
    }


def _offered_text(fragments, offered: Collection[str]) -> str:
    return " ".join(text for tools, text in fragments if set(tools) <= set(offered))


def _alternate(route: str, urls: Mapping[str, str]) -> str:
    if route == "field":
        location = f" at {urls['field']}" if urls.get("field") else ""
        return (
            "On site, run the local field MCP with --direct on a computer on the processor's "
            f"LAN and omit node. Remotely, use the operator login{location} and name "
            f"the site's {_SITE.mcp_text.route_name} node."
        )
    if route == "deploy":
        return (
            "Use a server whose target policy names the processor and allows the slot. "
            "Check server_connection_info there for deployment access."
        )
    if route == "build" and urls.get("build"):
        return f"Use the build endpoint {urls['build']}."
    if urls.get("programming"):
        return f"Use the programming endpoint {urls['programming']}."
    return "Use the programming endpoint."


def connection_routes(
    *, registered: Collection[str], offered: Collection[str], field: Mapping[str, Any],
    programs_mounted: bool, crestron_database_installed: bool, live_targets: int,
    urls: Mapping[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    urls = urls or endpoints()
    result: dict[str, dict[str, Any]] = {}
    for name, route in ROUTES.items():
        in_profile = [tool for tool in route["tools"] if tool in registered]
        tools = [tool for tool in in_profile if tool in offered]
        entry: dict[str, Any] = {
            "purpose": route["purpose"], "available": False, "tools": tools,
            "reason_code": None, "next": "",
        }
        if not in_profile:
            entry.update(reason_code=NOT_IN_PROFILE, next=_alternate(name, urls))
        elif not tools:
            entry.update(
                reason_code=ACCESS_NOT_GRANTED,
                next=f"This login lacks {route['operation']}. " + _alternate(name, urls),
            )
        elif name in ("inspect", "author") and not programs_mounted:
            entry.update(
                reason_code=PROGRAMS_NOT_MOUNTED,
                next="This server has no program corpus mounted; the operator must configure one.",
            )
        elif name == "build" and not crestron_database_installed:
            entry.update(
                reason_code=CRESTRON_DATABASE_MISSING,
                next="Run simplwin setup on this server or use a server with the Crestron database installed.",
            )
        elif name == "field" and not field.get("enabled"):
            entry.update(reason_code=FIELD_NOT_ENABLED, next=_alternate(name, urls))
        elif name == "field" and not field.get("processor_login_configured"):
            entry.update(
                reason_code=FIELD_LOGIN_MISSING,
                next="The operator must configure the processor login on this server.",
            )
        elif name == "deploy" and live_targets < 1:
            entry.update(reason_code=LIVE_TARGET_MISSING, next=_alternate(name, urls))
        else:
            entry.update(available=True, next=_offered_text(route["use"], tools))
        if name == "field" and entry["available"]:
            if field.get("direct_lan"):
                entry["next"] += " This server reaches its own LAN: omit node."
            else:
                route_name = _SITE.mcp_text.route_name
                entry["next"] += f" This server reaches a site only through its {route_name} node: pass node."
            nodes = [node for node in field.get("nodes", []) if isinstance(node, str) and node != "*"]
            if nodes:
                entry["next"] += " Nodes enabled here: " + ", ".join(nodes[:8]) + "."
        result[name] = entry
    return result


def profile_name(routes: Mapping[str, Mapping[str, Any]]) -> str:
    listed = [name for name, route in routes.items() if route["reason_code"] != NOT_IN_PROFILE]
    if listed == ["inspect", "field"]:
        return "field debugging"
    if routes["deploy"]["available"]:
        return "programming and live work"
    return "programming"


def instructions(routes: Mapping[str, Mapping[str, Any]], *, source_sha: str | None) -> str:
    lines = [
        f"SimplWinCLI {(source_sha or 'unknown')[:12]}: inspect, edit and build Crestron SIMPL "
        "Windows programs and debug running processors.",
        "Call server_connection_info first. It reports this connection's routes, why a route "
        "is unavailable and the next call. Tool sets differ by "
        "server profile, login and client; a missing tool is explained there, not by its count.",
        "",
        f"This server profile: {profile_name(routes)}.",
    ]
    for name, route in routes.items():
        state = "available" if route["available"] else f"unavailable ({route['reason_code']})"
        lines.append(f"- {name}: {state}. {route['next']}")
    lines += [
        "",
        "Executed builds and preparations return terminal.status and terminal.call_id. "
        "explain_call(call_id) re-reads the complete report without another compile. "
        "A finished background task is not a build result; read the terminal status.",
        "Guides: resource simpl://start for first use; prompt diagnose-misbehaving-program "
        "for troubleshooting.",
        LESSONS_INSTRUCTION,
    ]
    text = "\n".join(lines)
    if len(text.encode("utf-8")) > MAX_INSTRUCTION_BYTES:
        raise ValueError("initialize instructions exceed their bound")
    return text


_JOBS = (
    ("Troubleshoot a running processor", ("field",), (
        (("server_connection_info",), "server_connection_info: confirm the field route and "
         "whether node is required."),
        (("field_home_log",), "For Crestron Home, field_home_log(host[, node]) captures logs in one login. "
         "Use kinds=[\"timeline\"] to see buttons, fired schedules, IF results and actions together. "
         "Use watch_seconds=30 for new lines only. A quiet file can mean delayed writes. Page by call_id."),
        (("field_open",), "field_open(host, slot, program) with the SMW and SIG of the program "
         "that is running. An unknown host key returns its fingerprint; confirm the target, "
         "then repeat with accept_host_key."),
        (("field_open",), "Compare the returned observed program identity with the program you supplied."),
        (("field_probe",), "field_probe(session_id, read=[names]) for values. Stimulus needs "
         "both authorize_live=true and acknowledge_unverified_source=true. Check "
         "the restoration result. Restoring a signal does not undo a physical effect."),
        (("field_close",), "field_close. One session is reused for every probe; do not open a "
         "second."),
    )),
    ("Understand a program or find a signal", ("inspect",), (
        (("discover_programs",), "discover_programs(query) for a handle."),
        (("home_log_read",), "For Crestron Home use home_log_read(path=...) for a saved log or "
         "home_log_read(call_id=...) to page a permitted capture without reconnecting. "
         "Use kinds=['trace'] for logic and operations. In private, trace_details=true adds IF values and targets. "
         "Timing alone cannot identify the caller or confirm a device responded."),
        (("home_map_read", "home_map_diff"), "If the user has a hand-recorded Home Setup map, ask for "
         "its path under the programs root. home_map_read(path=..., view='callers', label=...) lists what "
         "is configured to run a scene and view='actions' what a button runs. Look up a logged scene_id "
         "with native_id=... and report the gaps when exhaustive is false. "
         "home_map_diff(before=..., after=...) lists changes between two maps."),
        (("program_inspection_page",), "program_inspection_page(program, section) for bounded "
         "summaries; follow cursors until collection_complete."),
        (("read_program", "read_symbol", "trace_signal"), "read_program for a subtree, "
         "read_symbol for one block, trace_signal to walk a signal."),
        (("program_config_report", "device_endpoints"), "Check program_config_report and "
         "device_endpoints before blaming a join."),
    )),
    ("Change or add logic, modules or devices", ("inspect", "author"), (
        (("catalog_library_search", "catalog_library_describe"), "For a library part, "
         "catalog_library_search, and catalog_library_describe(section=\"construction\") if "
         "it is unfamiliar."),
        (("create_program_project",), "For a new program, create_program_project makes an empty "
         "locked project for a processor model. Keep the program path it returns for later adoptions."),
        (("adopt_program_project",), "For an existing program or a library part, adopt_program_project "
         "creates the locked copy. Add library_entries only for a library part."),
        ((), "Pass each manifest and lock exactly as returned. A relative path is tried under the "
         "programs root first and can open another job."),
        (("program_inspection_page", "read_symbol", "organize_program"), "program_inspection_page and "
         "read_symbol read only programs under the programs root. For a project in your outputs, "
         "organize_program lists Logic symbols by handle."),
        ((), "Draft and apply the whole batch with the device-tree or edit-intent tools. A "
         "separate plan call is only for a preview or a named finding."),
        (("adopt_program_project",), "Apply saves a separate .smw and leaves the project unchanged. To "
         "build it or edit it again, call adopt_program_project with the original program, that .smw "
         "as entrypoint_source and a new output_name. Then use the manifest and lock it returns."),
    )),
    ("Build", ("build",), (
        (("compile_native_project",), "compile_native_project once for the locked project, or "
         "compile_native_candidate for a published edit bundle. Apply alone publishes a .smw, which "
         "must be adopted before it can be built."),
        (("explain_call",), "Read terminal.status. On failure read terminal.reason_code and "
         "terminal.stage, then explain_call(call_id, section=...) for the detail. Change the "
         "implicated input before building again."),
    )),
    ("Load and verify", ("deploy",), (
        (("inspect_target_route",), "inspect_target_route(host) for the configured route and "
         "policy."),
        ((), "Deployment defaults to a plan. Confirm the build, slot and rollback with the operator. "
         "Set authorize_live=true only for the approved action."),
        ((), "Check the reported state before retrying. Verify the running identity and affected function."),
    )),
)


def start_guide(routes: Mapping[str, Mapping[str, Any]], *, source_sha: str | None) -> str:
    lines = [
        "# SimplWinCLI: start here",
        "",
        f"Server source {(source_sha or 'unknown')[:12]}; profile: {profile_name(routes)}.",
        "This guide is generated from the routes this connection can execute. "
        "server_connection_info returns the same state as data.",
        "",
        "## Routes on this connection",
        "",
    ]
    for name, route in routes.items():
        if route["available"]:
            lines.append(f"- **{name}** — available: {', '.join(route['tools'])}")
        else:
            lines.append(f"- **{name}** — unavailable ({route['reason_code']}). {route['next']}")
    lines += ["", "## Jobs", ""]
    for title, needed, steps in _JOBS:
        missing = [name for name in needed if not routes[name]["available"]]
        lines.append(f"### {title}")
        if missing:
            for name in missing:
                lines.append(
                    f"Not possible on this connection: {name} is unavailable "
                    f"({routes[name]['reason_code']}). {routes[name]['next']}"
                )
        else:
            offered = {"server_connection_info", "explain_call"}
            for name in needed:
                offered.update(routes[name]["tools"])
            usable = [text for tools, text in steps if set(tools) <= offered]
            lines.extend(f"{index}. {text}" for index, text in enumerate(usable, 1))
        lines.append("")
    lines += [
        "## Rules that prevent wasted work",
        "",
        "- A handle or output name belongs to the server and login that issued it.",
        "- Inspecting, drafting and planning publish nothing, and only a bundle or compile call "
        "keeps built artifacts. Batch edits, then build once.",
        "- A refusal names its reason. Fix the named input; do not retry unchanged or "
        "bypass with a raw compiler call.",
        "- A successful build is not a loaded program, and a loaded program is not a checked "
        "function. Report only what a result states.",
        "- Field debugging, deployment and build access are separate authorities.",
        "- If a tool named here is absent from your tool list, call "
        "server_connection_info(client_tools=[...your tool names...]) to see exactly which "
        "are missing and how to refresh.",
    ]
    return "\n".join(lines)


def diagnosis_preface(text: str, routes: Mapping[str, Mapping[str, Any]],
                      registered: Collection[str]) -> str:
    absent = sorted(set(_REFERENCE.findall(text)) - set(registered))
    lines = ["## On this connection", ""]
    field = routes["field"]
    if field["available"]:
        lines.append(
            "Live observation here uses the field session: " + field["next"]
            + " It needs no build, deployment record or project lock."
        )
    else:
        lines.append(
            f"Live observation is unavailable here ({field['reason_code']}). {field['next']} "
            "Continue the offline diagnosis from source and retained evidence."
        )
    if absent:
        lines.append(
            "Tools this method names that this server does not offer: "
            + ", ".join(absent)
            + ". Skip those steps here; server_connection_info names the route that has them."
        )
    return "\n".join(lines) + "\n\n" + text


def client_inventory(offered: Collection[str], client_tools: Any, *,
                     source_sha: str | None) -> dict[str, Any]:
    """Compare the tools a client says it sees with the ones this login is offered."""

    if (
        not isinstance(client_tools, list) or len(client_tools) > MAX_CLIENT_TOOLS
        or any(not isinstance(name, str) or len(name) > 128 for name in client_tools)
    ):
        raise ValueError("client_tools must be a bounded list of tool names")
    # Clients often prefix a server label (mcp__server__tool); compare the final name.
    seen = {name.rsplit("__", 1)[-1] for name in client_tools}
    missing = sorted(set(offered) - seen)
    unknown = sorted(name for name in seen - set(offered) if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name))
    return {
        "schema_version": INVENTORY_SCHEMA,
        "server_source_sha": source_sha,
        "server_offers": len(set(offered)),
        "client_reports": len(seen),
        "missing_from_client": missing,
        "not_offered_by_server": unknown[:64],
        "consistent": not missing and not unknown,
        "next": (
            "The client and server agree."
            if not missing and not unknown
            else "The server is reachable and at the reported source. Reconnect or refresh this "
                 "MCP registration so the client reloads its tool list; a difference in tool "
                 "names is a client cache or filter, not a failed registration. Names under "
                 "not_offered_by_server belong to another profile or an older release."
        ),
    }
