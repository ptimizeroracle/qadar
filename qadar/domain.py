"""Qadar domain types — pure immutable dataclasses, zero external dependencies.

Minimal canonical event and finding vocabulary for deterministic temporal
verification over AI agent tool-call trajectories.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Tier(str, Enum):
    """Finding classification tier."""

    CONTRACT_VIOLATION = "CONTRACT_VIOLATION"


@dataclass(frozen=True, slots=True)
class ToolCallEvent:
    """A single tool-call event observed in an agent trajectory."""

    event_id: str
    run_id: str
    parent_event_id: str | None
    ts: datetime
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    result_ref: str = ""


@dataclass(frozen=True, slots=True)
class Finding:
    """A deterministic temporal contract violation with a witness trace."""

    finding_id: str
    tier: Tier
    source_ref: str
    sink_ref: str
    evidence: dict[str, Any] = field(default_factory=dict)
    severity: int = 5
    data_class: str | None = None
    contract_id: str | None = None
