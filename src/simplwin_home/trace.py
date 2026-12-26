"""Independent observations in Crestron Home diagnostic messages."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

TRACE_KINDS = (
    "room-dnd", "callback", "event-ref", "feedback-ref", "operation-attempt", "operation-executed",
    "event-logic", "condition", "room-state-event",
)
TRACE_HINTS = (
    "Do Not Disturb changed to", "subscribe command fired", "Operation = native:", "operation 'native:",
    "Triggering event logic for", "Condition is ", "event: RoomStateChanged",
)

_CONDITION = re.compile(
    r"System\|RuntimeSubsystem\|GeneralMessage\| *Condition is (True|False) for IF "
    r"\('(?P<name>[^'|]{1,256})' with current value '(?P<current>[^'|]{0,256})' "
    r"Equal '(?P<expected>[^'|]{0,256})'\)"
)
_TARGET = r" on target '(?P<target>(?:[^'|]|'(?=\w)){1,256})'\."
_MEDIA_EVENT = re.compile(
    r"None\|Event\|GeneralMessage\| *Triggering event logic for "
    r"'((?:Media Zone|Video Endpoint) (?:On|Off))'" + _TARGET
)
_NATIVE_EVENT = re.compile(
    r"Programming\\Manager: +Triggering event logic for '(native:eventCurrentVideoSourceChanged)'" + _TARGET
)

_LOCATION_CHANGE = (
    r'(?P<room>[^|"]{1,100}): Do Not Disturb changed to '
    r'(?P<value>True|False) on Location "(?P=room)" \(ID #(?P=id)\)\.'
)
_ROOM_DND = re.compile(r"Locations\\(?P<id>[0-9]{1,10})\|" + _LOCATION_CHANGE)
# The application listing drops the separator. The repeated ID and name disambiguate numeric room names.
_LISTED_DND = re.compile(r"Locations\\(?P<id>[0-9]{1,10})" + _LOCATION_CHANGE)
_ROOM_STATE_EVENT = (
    r"RPC\InterProcessor\Manager\Keypads\Bridge: SystemManager_SystemManagerEvents "
    "event: RoomStateChanged data: Crestron.Seawolf.Room"
)
_LOCAL_SECOND = r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}"
_THREAD = r" +\[ *[0-9]{1,9}\] +\[[^\[\]|]{1,64}\]"
_CONSOLE = re.compile(rf"(?P<stamp>{_LOCAL_SECOND}\.[0-9]{{3}}){_THREAD} +\[INFO\] +(?P<message>.+)")
# Home prints .000 even for events that appeared at different milliseconds on the console.
_APP_LIST = re.compile(rf"(?P<stamp>{_LOCAL_SECOND})\.000 +\[app\] +\[INFO\]{_THREAD} +(?P<message>.+)")
_CALLBACK = re.compile(
    r"Programming\\Engine: +([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,7})"
    r" +: +(?P<kind>[A-Za-z]+) from CH (?P<target>[A-Za-z0-9._-]+) subscribe command fired:"
)
_REFERENCE = re.compile(r"Programming\\Engine: +Operation = (native:[A-Za-z]+)")
_REFERENCE_KINDS = {
    "native:eventDoNotDisturbChanged": "event-ref",
    "native:fbDoNotDisturb": "feedback-ref",
}
_OPERATION = re.compile(
    r"Programming\\Engine: +(?P<phase>Attempting to execute|Executed) operation "
    r"'(?P<id>native:[A-Za-z]{1,64})' on target "
    r"'(?P<target>[A-Za-z][A-Za-z0-9_]{0,63}(?:\.[A-Za-z][A-Za-z0-9_]{0,63}){1,15})'"
    r"(?: with the following prompt values:Key = 'Source', Value='(?P<source>[0-9]{1,10})')?"
)
_OPERATION_IDS = {
    "native:fbDoNotDisturb", "native:SetDoNotDisturbTrue", "native:SetDoNotDisturbFalse",
    "native:fbSource", "native:fbVideoSource", "native:PowerOff", "native:Route",
}


def classify_event(message: str, *, details: bool = False) -> tuple[str, dict[str, Any]] | None:
    if match := _CONDITION.fullmatch(message):
        fields = {"operator": "Equal", "result": match[1] == "True"}
        if details:
            fields.update(name=match["name"], current_value=match["current"], expected_value=match["expected"])
        return "condition", fields
    if match := _MEDIA_EVENT.fullmatch(message):
        return "event-logic", {"event": match[1], **({"target": match["target"]} if details else {})}
    return None


def classify_info(message: str, *, details: bool = False, listed: bool = False) -> tuple[str, dict[str, Any]] | None:
    # Multiple subscriptions can fire for one change. Adjacent lines have no shared event ID.
    if message == _ROOM_STATE_EVENT:
        return "room-state-event", {"event": "RoomStateChanged"}
    if match := (_LISTED_DND if listed else _ROOM_DND).fullmatch(message):
        fields = {"room_id": int(match["id"]), "value": match["value"] == "True"}
        if details:
            fields["room"] = match["room"]
        return "room-dnd", fields
    if match := _NATIVE_EVENT.fullmatch(message):
        return "event-logic", {"operation_id": match[1], **({"target": match["target"]} if details else {})}
    if (match := _REFERENCE.fullmatch(message)) and (kind := _REFERENCE_KINDS.get(match[1])):
        return kind, {"operation_id": match[1]}
    if (match := _OPERATION.fullmatch(message)) and match["id"] in _OPERATION_IDS:
        attempt = match["phase"] == "Attempting to execute"
        if match["source"] and not (attempt and match["id"] == "native:Route"):
            return None
        fields = {"operation_id": match["id"]}
        if details:
            fields["target_type"] = match["target"]
            if match["source"]:
                fields["source_argument"] = match["source"]
        return ("operation-attempt" if attempt else "operation-executed"), fields
    if match := _CALLBACK.fullmatch(message):
        try:
            dt.datetime.fromisoformat(match[1])
        except ValueError:
            return None
        fields = {"local_stamp": match[1]}
        if details:
            fields.update(callback_kind=match["kind"], target_type=match["target"])
        return "callback", fields
    return None


def classify_console(line: str, *, details: bool = False) -> tuple[str, str, dict[str, Any]] | None:
    """Accept only complete timestamped Home INFO messages in a redacted console transcript."""
    match = _CONSOLE.fullmatch(line) or _APP_LIST.fullmatch(line)
    if not match or "[REDACTED]" in line or "\ufffd" in line:
        return None
    try:
        dt.datetime.fromisoformat(match["stamp"])
    except ValueError:
        return None
    if row := classify_info(match["message"], details=details, listed=match.re is _APP_LIST):
        return match["stamp"], *row
    return None
