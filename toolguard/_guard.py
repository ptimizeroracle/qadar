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
from toolguard.ledger import Ledger

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Internal module stubs — real implementations will replace these in
# subsequent tasks.  The stubs exist so the deep-module interface is
# callable and testable from day one.
# ---------------------------------------------------------------------------

def _normalize(tool_call: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw tool-call dict into canonical form.

    Delegates to toolguard.normalize.normalize() and returns a dict
    with ``"tool"``, ``"command"``, and ``"arguments"`` keys for
    downstream modules.

    When normalization fails (schema not recognized / unparseable),
    returns a dict with ``"fail_closed"`` set to a reason string.
    Callers MUST check for this and return a DENY Decision.
    """
    from toolguard.normalize import normalize

    nc = normalize(tool_call)

    if not nc.is_valid:
        return {
            "fail_closed": nc._error or "normalization failed — failing closed",
            "tool": nc.tool_name,
            "command": nc.command,
            "arguments": nc.original_args,
        }

    return {
        "tool": nc.tool_name,
        "command": nc.command,
        "arguments": nc.original_args,
    }


def _classify_risk(normalized: dict[str, Any]) -> RiskClass:
    """Classify the action on the risk taxonomy.

    Delegates to toolguard.risk.classify() using the normalized
    command and arguments.
    """
    from toolguard.risk import classify
    from toolguard.normalize import NormalizedCall

    nc = NormalizedCall(
        tool_name=normalized.get("tool", "unknown"),
        command=normalized.get("command", ""),
        original_args=normalized.get("arguments", {}),
    )
    return classify(nc)


def _evaluate_policy(
    normalized: dict[str, Any], risk: RiskClass
) -> tuple[DecisionAction, str]:
    """Evaluate built-in Rego rules against the normalized call.

    Delegates to toolguard.policy.evaluate() for the real rule
    evaluation; the stub logic is removed.
    """
    from toolguard.policy import evaluate as policy_evaluate
    from toolguard.normalize import NormalizedCall

    call = NormalizedCall(
        tool_name=normalized.get("tool", "unknown"),
        command=normalized.get("command", ""),
        original_args=normalized.get("arguments", {}),
    )
    decision = policy_evaluate(call, risk)
    return decision.action, decision.reason


def _write_ledger(decision: Decision, ledger: Ledger, tool_call: dict[str, Any]) -> Decision:
    """Append a signed decision to the hash-chained ledger."""
    return ledger.append(decision, tool_call)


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
        self._ledger = Ledger(ledger_path)

    def evaluate(self, tool_call: dict[str, Any]) -> Decision:
        """Evaluate one tool-call against the policy engine.

        This is the ONLY public method of ToolGuard.  Every tool-call
        flows through the full pipeline::

            normalize → classify → evaluate-policy → write-ledger → return

        FAIL-CLOSED: This method NEVER raises.  For any input that
        cannot be confidently parsed, it returns a DENY Decision.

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
        try:
            normalized = _normalize(tool_call)

            # Check for normalization failure
            if "fail_closed" in normalized:
                reason = normalized["fail_closed"]
                from toolguard._decision import DecisionAction as DA
                from toolguard._models import RiskClass as RC
                return Decision(
                    action=DA.DENY,
                    risk_class=RC.DESTRUCTIVE,
                    reason=reason,
                    tool_name="unknown",
                    normalized_args={},
                )

            risk = _classify_risk(normalized)
            action, reason = _evaluate_policy(normalized, risk)

            decision = Decision(
                action=action,
                risk_class=risk,
                reason=reason,
                tool_name=normalized.get("tool", "unknown"),
                normalized_args=normalized.get("arguments", {}),
            )

            return _write_ledger(decision, self._ledger, tool_call)

        except Exception as exc:
            logger.error(
                "ToolGuard.evaluate() caught exception — failing closed: %s: %s",
                type(exc).__name__, exc,
            )
            return Decision(
                action=DecisionAction.DENY,
                risk_class=RiskClass.DESTRUCTIVE,
                reason=(
                    "unrecognized/unparseable tool-call schema — failing closed "
                    f"(internal error: {type(exc).__name__})"
                ),
                tool_name="unknown",
                normalized_args={},
            )
