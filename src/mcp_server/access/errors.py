"""`AccessDenied` is a `PermissionError` so the server's `ValueError` fallbacks never swallow a refusal."""

from __future__ import annotations


class AccessContractError(ValueError):
    """A grant, token record, or store on disk does not satisfy its contract."""


class AuditIncomplete(RuntimeError):
    """A live call passed dispatch but its final audit entry could not be confirmed."""


class AccessDenied(PermissionError):
    """Carries no credential material."""

    def __init__(self, reason: str, detail: str = "", policy: str = "") -> None:
        self.reason = reason
        self.detail = detail
        #: Client-facing policy text must be independent of caller identity and target.
        self.policy = policy
        super().__init__(f"{reason}: {detail}" if detail else reason)


NO_TARGET_AUTHORITY = (
    "by policy this edge carries no processor authority, offline or live; run "
    "target-scoped tools on a target-granted edge (simpl-windows-live) or with "
    "the simplwin CLI"
)


NO_CREDENTIAL = "MCPA-NO-CREDENTIAL"
MALFORMED_CREDENTIAL = "MCPA-MALFORMED-CREDENTIAL"
UNKNOWN_CREDENTIAL = "MCPA-UNKNOWN-CREDENTIAL"
BAD_SECRET = "MCPA-BAD-SECRET"
REVOKED_CREDENTIAL = "MCPA-REVOKED-CREDENTIAL"
EXPIRED_CREDENTIAL = "MCPA-EXPIRED-CREDENTIAL"
WRONG_AUDIENCE = "MCPA-WRONG-AUDIENCE"
STORE_UNAVAILABLE = "MCPA-STORE-UNAVAILABLE"
AUDIT_UNAVAILABLE = "MCPA-AUDIT-UNAVAILABLE"
AUDIT_INCOMPLETE = "MCPA-AUDIT-INCOMPLETE"

UNCLASSIFIED_TOOL = "MCPA-UNCLASSIFIED-TOOL"
OPERATION_NOT_GRANTED = "MCPA-OPERATION-NOT-GRANTED"
CORPUS_NOT_GRANTED = "MCPA-CORPUS-NOT-GRANTED"
TARGET_NOT_GRANTED = "MCPA-TARGET-NOT-GRANTED"
SLOT_NOT_GRANTED = "MCPA-SLOT-NOT-GRANTED"
OUTPUT_NOT_GRANTED = "MCPA-OUTPUT-NOT-GRANTED"
DOCUMENT_NOT_BOUND = "MCPA-DOCUMENT-NOT-BOUND"
TOOL_NOT_SLOT_BINDABLE = "MCPA-TOOL-NOT-SLOT-BINDABLE"
TOOL_LOCAL_ONLY = "MCPA-TOOL-LOCAL-ONLY"

ACCESS_NOT_CONFIGURED = "MCPA-ACCESS-NOT-CONFIGURED"

#: A busy sandbox slot reports capacity after authorization has succeeded.
SANDBOX_BUSY = "MCPA-SANDBOX-BUSY"

AUTHENTICATION_REASONS = frozenset(
    {
        NO_CREDENTIAL,
        MALFORMED_CREDENTIAL,
        UNKNOWN_CREDENTIAL,
        BAD_SECRET,
        REVOKED_CREDENTIAL,
        EXPIRED_CREDENTIAL,
        WRONG_AUDIENCE,
        STORE_UNAVAILABLE,
    }
)
