"""Qadar — deterministic forensic engine for agent tool-call trajectories.

\"ToolGuard blocks; Qadar proves.\"

Re-exports the domain vocabulary from §1 of the Qadar MVP spec.
"""

from qadar.eventsource import EventSource
from qadar.builder import FindingBuilder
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
from qadar.proof import ProofEmitter
from qadar.session import FindingLedger, QadarSession
from qadar.sinks import SinkClassifier, SinkClassifierConfig
from qadar.sources import SourceDetector, SourceDetectorConfig, SourceDetectorError

__all__ = [
    "AuthBeforeActionMonitor",
    "ContractMonitor",
    "DeclassPolicy",
    "EventSource",
    "Finding",
    "FindingBuilder",
    "FindingLedger",
    "Label",
    "LogBeforeDestructiveMonitor",
    "MonitorSet",
    "NoActAfterFailureMonitor",
    "ProofEmitter",
    "ProofRecord",
    "ProvenanceGraph",
    "QadarSession",
    "SinkClassifier",
    "SinkClassifierConfig",
    "SinkInfo",
    "SourceDetector",
    "SourceDetectorConfig",
    "SourceDetectorError",
    "Taint",
    "TaintEngine",
    "Tier",
    "ToolCallEvent",
    "Violation",
]
