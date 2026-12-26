"""Authorization decision for one MCP tool call; corpus and output are enforced in `context`, not here."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from . import errors
from .catalog import (
    HOST_ARGUMENT,
    SLOT_ARGUMENT,
    SLOT_FROM_ARGUMENT,
    SLOT_FROM_DOCUMENT,
    SLOT_FROM_SERVER_DEFAULT,
    SLOT_UNBINDABLE,
    classify,
)
from .errors import AccessDenied
from .grant import FIELD_LIVE
from .tokens import Principal

#: Record whether the argument check or the document resolver established the slot.
NOT_APPLICABLE = "not-applicable"
SUPPLIED = "supplied"
SERVER_DEFAULT = "server-default"
DOCUMENT_CARRIED = "document-carried"


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    tool: str
    operation: str
    target: str | None = None
    slot: int | None = None
    slot_source: str = NOT_APPLICABLE

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "tool": self.tool,
            "operation": self.operation,
            "target": self.target,
            "slot": self.slot,
            "slot_source": self.slot_source,
        }


def decide(
    principal: Principal,
    tool_name: str,
    arguments: Mapping[str, Any] | None,
    *,
    default_slot: int,
) -> Decision:
    """Never raises for a denial; it returns one."""

    args = dict(arguments or {})
    try:
        tool = classify(tool_name)
    except AccessDenied as denied:
        return Decision(
            allowed=False,
            reason=denied.reason,
            tool=tool_name,
            operation="unknown",
        )

    grant = principal.grant
    operation = next((op for op in (tool.operation, *tool.alternatives) if grant.permits_operation(op)), tool.operation)
    if not grant.permits_operation(operation):
        return Decision(
            allowed=False,
            reason=errors.OPERATION_NOT_GRANTED,
            tool=tool_name,
            operation=operation,
        )

    if tool.local_only:
        # Check class authority first so the refusal names the earliest missing permission.
        return Decision(
            allowed=False,
            reason=errors.TOOL_LOCAL_ONLY,
            tool=tool_name,
            operation=operation,
        )

    if tool.slot == SLOT_UNBINDABLE:
        return Decision(
            allowed=False,
            reason=errors.TOOL_NOT_SLOT_BINDABLE,
            tool=tool_name,
            operation=operation,
        )

    # An offline validation can still disclose a target, so its host is scoped too.
    target = args.get(HOST_ARGUMENT)
    if target is not None or tool.home_logs:
        target = str(target).strip() if target is not None else ""
        permitted = (grant.permits_home_logs(target, refresh=args.get("refresh_log", False) is not False)
                     if tool.home_logs else grant.permits_target(target))
        if not permitted:
            return Decision(
                allowed=False,
                reason=errors.TARGET_NOT_GRANTED,
                tool=tool_name,
                operation=operation,
                target=target,
            )

    slot: int | None = None
    slot_source = NOT_APPLICABLE
    if tool.slot in (SLOT_FROM_ARGUMENT, SLOT_FROM_SERVER_DEFAULT):
        if target is None:
            return Decision(
                allowed=False,
                reason=errors.TARGET_NOT_GRANTED,
                tool=tool_name,
                operation=operation,
            )
        supplied = args.get(SLOT_ARGUMENT) if tool.takes_slot else None
        if supplied is None:
            slot, slot_source = int(default_slot), SERVER_DEFAULT
        elif isinstance(supplied, bool) or not isinstance(supplied, int):
            return Decision(
                allowed=False,
                reason=errors.SLOT_NOT_GRANTED,
                tool=tool_name,
                operation=operation,
                target=target,
                slot=None,
                slot_source=SUPPLIED,
            )
        else:
            slot, slot_source = int(supplied), SUPPLIED
        if not grant.permits_slot(target, slot):
            return Decision(
                allowed=False,
                reason=errors.SLOT_NOT_GRANTED,
                tool=tool_name,
                operation=operation,
                target=target,
                slot=slot,
                slot_source=slot_source,
            )
    elif tool.slot == SLOT_FROM_DOCUMENT:
        # Document-carried slots are bound at resolution before contact.
        slot_source = DOCUMENT_CARRIED

    return Decision(
        allowed=True,
        reason="ok",
        tool=tool_name,
        operation=operation,
        target=target,
        slot=slot,
        slot_source=slot_source,
    )


def visible_tools(principal: Principal, tool_names: list[str]) -> list[str]:
    """Presentation only: a hidden tool is still refused by `decide` if called."""

    out = []
    for name in tool_names:
        try:
            tool = classify(name)
        except AccessDenied:
            continue
        if tool.slot == SLOT_UNBINDABLE or tool.local_only:
            continue
        if tool.home_logs and not any(target.home_logs for target in principal.grant.targets):
            continue
        if tool.operation == FIELD_LIVE and tool.takes_slot and not any(t.slots for t in principal.grant.targets):
            continue
        if any(principal.grant.permits_operation(op) for op in (tool.operation, *tool.alternatives)):
            out.append(name)
    return out
