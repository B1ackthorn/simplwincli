from __future__ import annotations


class ControllerError(Exception):
    """Base class for controller construction and contract errors."""


class ContractValidationError(ControllerError):
    def __init__(self, contract: str, errors: list[str]) -> None:
        self.contract = contract
        self.errors = tuple(errors)
        joined = "; ".join(errors[:5])
        if len(errors) > 5:
            joined += f"; and {len(errors) - 5} more"
        super().__init__(f"{contract} contract validation failed: {joined}")


class RegistryError(ControllerError):
    """The capability registry is missing or structurally invalid."""


class AdapterInputError(ControllerError):
    """A portable adapter received invalid semantic input."""


class AdapterDependencyError(ControllerError):
    """A portable adapter dependency is missing or unavailable."""
