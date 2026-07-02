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
from qadar.sources import SourceDetector, SourceDetectorConfig

__all__ = [
    "Finding",
    "Label",
    "ProofRecord",
    "ProvenanceGraph",
    "SinkInfo",
    "SourceDetector",
    "SourceDetectorConfig",
    "Taint",
    "Tier",
    "ToolCallEvent",
]
