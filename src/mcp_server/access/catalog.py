"""Operation class and slot source for every MCP tool, held total against the server by `test_access.py`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .errors import AccessDenied, UNCLASSIFIED_TOOL
from .grant import BENCH_LIVE, EDIT_BUILD, FIELD_LIVE, READ

# Used by structural checks only; output-root resolution enforces confinement.
OUTPUT_ARGUMENTS = frozenset(
    {
        "output_name",
        "preserve_name",
        "package_output_name",
        "build_output_name",
        "record_name",
    }
)
HOST_ARGUMENT = "host"
SLOT_ARGUMENT = "slot"

SLOT_NONE = "none"
SLOT_FROM_ARGUMENT = "argument"
SLOT_FROM_SERVER_DEFAULT = "server-default"
SLOT_FROM_DOCUMENT = "document"
SLOT_UNBINDABLE = "unbindable"
SLOT_SOURCES = (
    SLOT_NONE,
    SLOT_FROM_ARGUMENT,
    SLOT_FROM_SERVER_DEFAULT,
    SLOT_FROM_DOCUMENT,
    SLOT_UNBINDABLE,
)

#: The structural test checks this helper and its call to require_document_target.
DOCUMENT_BINDER = "_bind_document_targets"


@dataclass(frozen=True)
class ToolClass:
    operation: str
    slot: str = SLOT_NONE
    #: Local-only tools cannot be granted to authenticated principals.
    local_only: bool = False
    alternatives: tuple[str, ...] = ()
    home_logs: bool = False

    def __post_init__(self) -> None:
        if self.slot not in SLOT_SOURCES:
            raise AccessDenied(
                UNCLASSIFIED_TOOL, f"unknown slot source {self.slot!r}"
            )

    @property
    def takes_slot(self) -> bool:
        return self.slot == SLOT_FROM_ARGUMENT


def _read(**kwargs: Any) -> ToolClass:
    return ToolClass(READ, **kwargs)


def _build(**kwargs: Any) -> ToolClass:
    return ToolClass(EDIT_BUILD, **kwargs)


def _live(**kwargs: Any) -> ToolClass:
    return ToolClass(BENCH_LIVE, **kwargs)


TOOL_CLASSES: dict[str, ToolClass] = {
    "list_programs": _read(local_only=True),
    "discover_programs": _read(),
    "controller_capabilities": _read(),
    "server_connection_info": _read(),
    "explain_call": _read(),
    "field_open": ToolClass(FIELD_LIVE, slot=SLOT_FROM_ARGUMENT),
    "field_probe": ToolClass(FIELD_LIVE, slot=SLOT_FROM_ARGUMENT),
    "field_close": ToolClass(FIELD_LIVE, slot=SLOT_FROM_ARGUMENT),
    "field_home_log": ToolClass(FIELD_LIVE, home_logs=True),
    "home_log_read": _read(),
    "home_map_read": _read(),
    "home_map_diff": _read(),
    "controller_route": _read(),
    "corpus_query": _read(),
    "corpus_report": _read(),
    "project_doctor": _read(),
    "preflight_program_modules": _read(),
    "catalog_search": _read(),
    "catalog_library_import": _build(),
    "catalog_libraries": _read(),
    "catalog_library_search": _read(),
    "catalog_library_describe": _read(),
    "catalog_library_resolve": _read(),
    "catalog_resolve_module": _read(),
    "catalog_modules_page": _read(),
    "catalog_module_page": _read(),
    "program_inspection_page": _read(),
    "program_resume_context": _read(),
    "processor_swap_request_schema": _read(),
    "plan_processor_swap": _read(),
    "module_upgrade_request_schema": _read(),
    "catalog_search_stock_symbol": _read(),
    "catalog_resolve_stock_symbol": _read(),
    "catalog_lookup_device_model": _read(),
    "server_release_identity": _read(),
    "classify_module_change": _read(),
    "plan_module_upgrade": _read(),
    "module_upgrade_impact_page": _read(),
    "plan_program_edit": _read(),
    "draft_program_edit_intent": _read(),
    "plan_program_edit_intent": _read(),
    "draft_device_tree_edit": _read(),
    "plan_device_tree_edit": _read(),
    "plan_room_template": _read(),
    "plan_timer_profile": _read(),
    "compare_lpz_artifacts": _read(),
    "attribute_build_packages": _read(),
    "preview_simplplus_headers": _read(),
    "diff_simplplus_headers": _read(),
    "describe_program": _read(),
    "program_semantic_identities": _read(),
    "find_module_instances": _read(),
    "get_module_pins": _read(),
    "read_program": _read(),
    "read_symbol": _read(),
    "program_config_report": _read(),
    "program_input_references": _read(),
    "trace_signal": _read(),
    "lint_program": _read(),
    "device_endpoints": _read(),
    "resolve_signal": _read(),
    "get_signal_map": _read(),
    "search_signals": _read(),
    "transaction_replay": _read(),
    "scenario_contract": _read(),
    "scenario_resolve": _read(),
    "scenario_validate": _read(),
    "scenario_replay": _read(),
    "scenario_watch_replay": _read(),
    "corpus_index": _build(),
    "resolve_project": _build(),
    "create_program_project": _build(),
    "adopt_program_project": _build(),
    "prepare_ir_inputs": _build(),
    "prepare_managed_inputs": _build(),
    "bundle_module_upgrade": _build(),
    "apply_program_edit": _build(),
    "bundle_program_edit": _build(),
    "apply_program_edit_intent": _build(),
    "apply_device_tree_edit": _build(),
    "apply_room_template": _build(),
    "apply_timer_profile": _build(),
    "read_output_artifact": _build(alternatives=(FIELD_LIVE,)),
    "bundle_program_edit_intent": _build(),
    "compile_native_project": _build(),
    "organize_program": _build(),
    "create_program_archive": _build(),
    "compile_native_candidate": _build(),
    "compile_native_simplsharp_project": _build(),
    "build_home_package": _build(),
    "package_simplsharp_clz": _build(),
    "transaction_validate": _build(),
    "transaction_validate_candidate": _build(),
    "scenario_rebind": _build(),
    "bench_health": _live(),
    "inspect_target_route": _live(),
    "diagnose_processor": _live(slot=SLOT_FROM_ARGUMENT),
    "panel_screenshot": _live(),
    # The offline Home import plan binds a future target write and needs its authority.
    "plan_home_package_import": _live(),
    "handoff_home_package_import": _live(),
    # Free-form console text cannot be confined by the decorative slot argument.
    "send_console_command": _live(slot=SLOT_UNBINDABLE),
    "stim_digital": _live(slot=SLOT_FROM_ARGUMENT),
    "stim_analog": _live(slot=SLOT_FROM_ARGUMENT),
    "watch_signals": _live(slot=SLOT_FROM_ARGUMENT),
    "bench_stim_sequence": _live(slot=SLOT_FROM_ARGUMENT),
    "panel_stim": _live(slot=SLOT_FROM_SERVER_DEFAULT),
    "device_connectivity": _live(),
    "deploy_program": _live(slot=SLOT_FROM_ARGUMENT),
    "build_and_deploy_program": _live(slot=SLOT_FROM_ARGUMENT),
    "restore_rollback": _live(slot=SLOT_FROM_ARGUMENT),
    "transaction_run": _live(slot=SLOT_FROM_DOCUMENT),
    "transaction_run_candidate": _live(slot=SLOT_FROM_DOCUMENT),
    # Acts on the deploy record's slot; the argument only checks agreement.
    "scenario_probe": _live(slot=SLOT_FROM_DOCUMENT),
    "scenario_run": _live(slot=SLOT_FROM_DOCUMENT),
    # Checked as an argument in both bindings; a deploy record must also agree.
    "scenario_watch": _live(slot=SLOT_FROM_ARGUMENT),
}


def classify(tool_name: str) -> ToolClass:
    entry = TOOL_CLASSES.get(tool_name)
    if entry is None:
        raise AccessDenied(
            UNCLASSIFIED_TOOL,
            f"tool {tool_name!r} has no operation class on the access boundary",
        )
    return entry
