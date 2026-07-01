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

__version__ = "0.2.0"

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass
from toolguard._guard import Guard, ToolGuard  # ToolGuard is a back-compat alias
from toolguard.gateway import evaluate
from toolguard.protocols import (
    ApprovalBroker,
    ApprovalOutcome,
    PolicyEngine,
)
from toolguard.builtin_policy import BuiltinPolicy
from toolguard.auto_deny import AutoDeny
from toolguard.rego_policy import RegoPolicy

__all__ = [
    # Core
    "Guard",
    "ToolGuard",          # backward-compat alias (deprecated — use Guard)
    "Decision",
    "DecisionAction",
    "RiskClass",
    "evaluate",
    # Protocols
    "PolicyEngine",
    "ApprovalBroker",
    "ApprovalOutcome",
    # Default implementations
    "BuiltinPolicy",
    "AutoDeny",
    "RegoPolicy",
]
