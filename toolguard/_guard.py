"""ToolGuard deep module — the single public entry point.

Internals
---------
Every tool-call flows through five internal modules:

1. normalize   — canonicalize the raw dict into a structured ToolCall.
2. risk        — classify the action into one of five RiskClass values.
3. policy      — evaluate OPA/Rego rules; return a verdict.
4. ledger      — write an append-only, hash-chained decision record.
5. gateway     — (v2) the MCP proxy that sits in front of tool servers.

None of these modules are exposed to the caller.  The caller only sees::

    decision = guard.evaluate(tool_call)
"""

from __future__ import annotations

import logging
from typing import Any

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Internal module stubs — real implementations will replace these in
# subsequent tasks.  The stubs exist so the deep-module interface is
# callable and testable from day one.
# ---------------------------------------------------------------------------

def _normalize(tool_call: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw tool-call dict into canonical form.

    (Stub — v1 delegates to the normalize module.  For now, pass through.)
    """
    return dict(tool_call)


def _classify_risk(normalized: dict[str, Any]) -> RiskClass:
    """Classify the action on the risk taxonomy.

    (Stub — always returns READ_ONLY.  Real classification ships in task 2.)
    """
    tool = (normalized.get("tool") or "").lower()
    args = str(normalized.get("arguments", {}))
    # Stub: look for destructive keywords in args to demonstrate the pipe
    destructive_keywords = {"drop", "delete", "rm -rf", "force-push", "truncate"}
    args_lower = args.lower()
    if any(kw in args_lower for kw in destructive_keywords):
        return RiskClass.DESTRUCTIVE
    return RiskClass.READ_ONLY


def _evaluate_policy(
    normalized: dict[str, Any], risk: RiskClass
) -> tuple[DecisionAction, str]:
    """Evaluate built-in Rego rules against the normalized call.

    (Stub — v1 uses hard-coded rules.  OPA engine integration ships in task 3.)
    """
    if risk == RiskClass.DESTRUCTIVE:
        return DecisionAction.REQUIRE_APPROVAL, "destructive action requires human approval"
    if risk == RiskClass.EXFILTRATION:
        return DecisionAction.DENY, "exfiltration blocked by default policy"
    if risk == RiskClass.CREDENTIAL_TOUCHING:
        return DecisionAction.REQUIRE_APPROVAL, "credential access requires approval"
    if risk == RiskClass.REVERSIBLE_WRITE:
        return DecisionAction.ALLOW, "reversible write allowed"
    return DecisionAction.ALLOW, "read-only operation allowed"


def _write_ledger(decision: Decision) -> Decision:
    """Append a signed decision to the hash-chained ledger.

    (Stub — v1 computes the decision_id and returns the frozen Decision.
    Disk write ships in task 4.)
    """
    # Compute the id so the caller gets a valid decision_id
    object.__setattr__(decision, "decision_id", decision.compute_id())
    return decision


# ---------------------------------------------------------------------------
# Deep module — the only class callers need
# ---------------------------------------------------------------------------

class ToolGuard:
    """Deterministic tool-call governance sidecar.

    Usage::

        guard = ToolGuard(policy_dir="./policies", ledger_path="./decisions.ldg")
        decision = guard.evaluate({"tool": "shell", "arguments": {"cmd": "ls"}})
        if decision.action == DecisionAction.ALLOW:
            execute(decision)
        elif decision.action == DecisionAction.REQUIRE_APPROVAL:
            await_human(decision)
        else:
            reject(decision)
    """

    def __init__(
        self,
        policy_dir: str = "./policies",
        ledger_path: str = "./decisions.ldg",
    ) -> None:
        """Configure the guard.

        Parameters
        ----------
        policy_dir:
            Path to a directory of ``.rego`` policy files.  Evaluated by the
            OPA engine (in-process Rego interpreter) on every ``evaluate`` call.
        ledger_path:
            Path to the append-only decision ledger file.  Each decision is
            written as a JSON line with a hash-chained ``decision_id``.
            New decisions are appended; the file is never truncated.
        """
        self._policy_dir = policy_dir
        self._ledger_path = ledger_path
        self._prev_decision_id: str | None = None

    def evaluate(self, tool_call: dict[str, Any]) -> Decision:
        """Evaluate one tool-call against the policy engine.

        This is the ONLY public method of ToolGuard.  Every tool-call
        flows through the full pipeline::

            normalize → classify → evaluate-policy → write-ledger → return

        Parameters
        ----------
        tool_call:
            A dict with at least ``"tool"`` (str) and ``"arguments"`` (dict)
            keys.  Optional: ``"caller"``, ``"session_id"``, ``"timestamp"``.

        Returns
        -------
        Decision
            A frozen dataclass with ``action``, ``risk_class``, ``reason``,
            and a ledger-backed ``decision_id``.
        """
        normalized = _normalize(tool_call)
        risk = _classify_risk(normalized)
        action, reason = _evaluate_policy(normalized, risk)

        decision = Decision(
            action=action,
            risk_class=risk,
            reason=reason,
            tool_name=normalized.get("tool", "unknown"),
            normalized_args=normalized.get("arguments", {}),
            prev_decision_id=self._prev_decision_id or "",
        )

        decision = _write_ledger(decision)
        self._prev_decision_id = decision.decision_id
        return decision
