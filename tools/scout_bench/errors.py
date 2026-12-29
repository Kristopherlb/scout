"""Structured fail-closed errors for Scout M1 benchmark contracts.

Every contract error identifies a concrete `field`, `reason`, and `correction`
so operators and external suite authors can fix inputs without reading Scout
internals.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class BenchError(ValueError):
    """Structured contract, policy, or execution error."""

    def __init__(
        self,
        code: str,
        field: str,
        reason: str,
        correction: str,
        *,
        exit_code: int = 2,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.code = code
        self.field = field
        self.reason = reason
        self.correction = correction
        self.exit_code = exit_code
        self.details = details or {}
        super().__init__(f"{code} [{field}]: {reason}. Fix: {correction}")

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "code": self.code,
            "field": self.field,
            "reason": self.reason,
            "correction": self.correction,
            "message": str(self),
        }
        if self.details:
            payload["details"] = self.details
        return payload
