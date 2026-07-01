"""ToolGuard — deterministic tool-call / MCP governance sidecar.

Deep module interface::

    from toolguard import ToolGuard

    guard = ToolGuard(policy_dir="./policies", ledger_path="./decisions.ldg")
    decision = guard.evaluate(tool_call)
    # decision.action ∈ {ALLOW, REQUIRE_APPROVAL, DENY}
"""

__version__ = "0.2.0"

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass
from toolguard._guard import ToolGuard
from toolguard.gateway import evaluate

__all__ = [
    "ToolGuard",
    "Decision",
    "DecisionAction",
    "RiskClass",
    "evaluate",
]
