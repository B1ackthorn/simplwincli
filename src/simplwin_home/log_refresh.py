"""Request one current log listing without returning console output."""

from __future__ import annotations

from simplwin_session.actor import SessionActor

from .logs import HomeLogError

_REQUEST = "pyng ErrorLog List Info -past:1 -include:SimplWinLogRead"
_REPLY = (
    "Filters=Info", "Specified Filters Only=False", "Past Duration=00:01:00",
    "Include=SimplWinLogRead", "Exclude=", "Prefer Include=",
)


def refresh_log(actor: SessionActor) -> None:
    # A listing can bring pending records to disk. Its filter acknowledgement is not a flush guarantee.
    reply = actor.run_command(_REQUEST, timeout=12.0, record=False)
    if not reply.ok or actor.closed or actor.disconnected or actor.desynchronized:
        raise HomeLogError("LOG-REFRESH-FAILED", "the log request did not finish on a healthy connection")
    if tuple(line.strip() for line in reply.response.splitlines() if line.strip()) != _REPLY:
        raise HomeLogError(
            "LOG-REFRESH-UNCONFIRMED",
            "Home did not confirm the log request. Program 0 command support may be off. Use a passive read.",
        )
