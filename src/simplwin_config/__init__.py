"""SIMPL configuration reports assign parameter roles only from an explicit relationship schema."""

from __future__ import annotations

from .report import CONFIG_REPORT_SCHEMA, build_config_report
from .schema import (
    CONFIG_RELATIONSHIP_SCHEMA_VERSION,
    RelationshipSchema,
    RelationshipSchemaError,
)

__all__ = [
    "CONFIG_REPORT_SCHEMA",
    "CONFIG_RELATIONSHIP_SCHEMA_VERSION",
    "RelationshipSchema",
    "RelationshipSchemaError",
    "build_config_report",
]
