"""Qadar — deterministic forensic engine for agent tool-call trajectories.

\"ToolGuard blocks; Qadar proves.\"

Re-exports the domain vocabulary from §1 of the Qadar MVP spec.
"""

from qadar.declass import DeclassPolicy
from qadar.domain import (
    Finding,
    Label,
    ProofRecord,
    SinkInfo,
    Taint,
    Tier,
    ToolCallEvent,
)
from qadar.engine import TaintEngine
from qadar.graph import ProvenanceGraph
from qadar.monitor import (
    AuthBeforeActionMonitor,
    ContractMonitor,
    LogBeforeDestructiveMonitor,
    MonitorSet,
    NoActAfterFailureMonitor,
    Violation,
)
from qadar.sinks import SinkClassifier, SinkClassifierConfig
from qadar.sources import SourceDetector, SourceDetectorConfig

__all__ = [
    "AuthBeforeActionMonitor",
    "ContractMonitor",
    "DeclassPolicy",
    "Finding",
    "Label",
    "LogBeforeDestructiveMonitor",
    "MonitorSet",
    "NoActAfterFailureMonitor",
    "ProofRecord",
    "ProvenanceGraph",
    "SinkClassifier",
    "SinkClassifierConfig",
    "SinkInfo",
    "SourceDetector",
    "SourceDetectorConfig",
    "Taint",
    "TaintEngine",
    "Tier",
    "ToolCallEvent",
    "Violation",
]
