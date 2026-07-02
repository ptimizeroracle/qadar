"""Qadar — deterministic forensic engine for agent tool-call trajectories.

\"ToolGuard blocks; Qadar proves.\"

Re-exports the domain vocabulary from §1 of the Qadar MVP spec.
"""

from qadar.domain import (
    Finding,
    Label,
    ProofRecord,
    SinkInfo,
    Taint,
    Tier,
    ToolCallEvent,
)
from qadar.graph import ProvenanceGraph

__all__ = [
    "Finding",
    "Label",
    "ProofRecord",
    "ProvenanceGraph",
    "SinkInfo",
    "Taint",
    "Tier",
    "ToolCallEvent",
]
