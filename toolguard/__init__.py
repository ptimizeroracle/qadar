"""ToolGuard — deterministic tool-call / MCP governance sidecar.

Deep module interface::

    from toolguard import Guard

    guard = Guard()
    decision = await guard.evaluate(tool_call)
    # decision.action ∈ {ALLOW, REQUIRE_APPROVAL, DENY}

Plugins (hidden behind Guard)::

    from toolguard import Guard, BuiltinPolicy, AutoDeny

    guard = Guard(policy=MyCustomPolicy(), approver=MyApprover())
"""

__version__ = "1.0.1"

from toolguard._decision import Decision, DecisionAction
from toolguard._guard import Guard, ToolGuard  # ToolGuard is a back-compat alias
from toolguard._models import RiskClass
from toolguard.auto_deny import AutoDeny
from toolguard.builtin_policy import BuiltinPolicy
from toolguard.gateway import evaluate
from toolguard.protocols import (
    ApprovalBroker,
    ApprovalOutcome,
    PolicyEngine,
)
from toolguard.rego_policy import RegoPolicy

__all__ = [
    "ApprovalBroker",
    "ApprovalOutcome",
    "AutoDeny",
    # Default implementations
    "BuiltinPolicy",
    "Decision",
    "DecisionAction",
    # Core
    "Guard",
    # Protocols
    "PolicyEngine",
    "RegoPolicy",
    "RiskClass",
    "ToolGuard",  # backward-compat alias (deprecated — use Guard)
    "evaluate",
]
