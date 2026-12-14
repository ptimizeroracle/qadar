"""Qadar — deterministic Past-Time FO-LTL verifier for AI agent trajectories."""

from qadar.domain import Finding, Tier, ToolCallEvent
from qadar.monitor import (
    AuthBeforeActionMonitor,
    ContractMonitor,
    LogBeforeDestructiveMonitor,
    MonitorSet,
    NoActAfterFailureMonitor,
    Violation,
)

__version__ = "0.2.0.dev0"

__all__ = [
    "AuthBeforeActionMonitor",
    "ContractMonitor",
    "Finding",
    "LogBeforeDestructiveMonitor",
    "MonitorSet",
    "NoActAfterFailureMonitor",
    "Tier",
    "ToolCallEvent",
    "Violation",
    "__version__",
]
