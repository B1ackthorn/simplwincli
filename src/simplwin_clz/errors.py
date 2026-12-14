from __future__ import annotations

from typing import Any


ERROR_SCHEMA = "simplwin.clz-package-error/v1"
REFUSAL_INVALID = "CLZ-INVALID-REQUEST"


class ClzError(RuntimeError):
    def __init__(
        self,
        detail: str,
        *,
        code: str | None = None,
        safety_result: dict | None = None,
    ) -> None:
        super().__init__(detail)
        self.code = code or REFUSAL_INVALID
        self.safety_result = safety_result

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "schema_version": ERROR_SCHEMA,
            "success": False,
            "refusal_code": self.code,
            "detail": str(self),
        }
        if self.safety_result is not None:
            value["safety"] = self.safety_result
        return value
