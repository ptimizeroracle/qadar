"""ToolGuard gateway — stateless entrypoint for the full governance pipeline.

This module provides the simplest possible integration path::

    from toolguard.gateway import evaluate

    decision = await evaluate({"tool": "shell", "arguments": {"cmd": "ls"}})
    if decision.action == DecisionAction.ALLOW:
        execute(decision)

The ``evaluate()`` function composes the full pipeline (normalize →
classify → policy → ledger) behind a single async call.  For stateful,
configurable usage (custom policy directories, shared ledgers), use
``toolguard.ToolGuard`` instead — this module is the convenience wrapper.

FAIL-CLOSED GUARANTEE
---------------------
evaluate() NEVER raises.  For any input — None, non-dict, malformed
schema, unparseable JSON, internal errors — it returns a DENY Decision
with a reason explaining why the call was blocked.  The default posture
is fail-closed: if we cannot confidently parse and classify a tool-call,
we deny it.  A governance tool that fails open is worse than useless.

The ``request_approval()`` stub is a placeholder for the v2
human-in-the-loop flow.  It exists so agent runtimes that receive a
``REQUIRE_APPROVAL`` decision have a documented hook to await without
modifying their control flow.
"""

from __future__ import annotations

import logging
from typing import Any

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass
from toolguard.ledger import Ledger
from toolguard._guard import _normalize, _classify_risk, _evaluate_policy, _write_ledger

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Fail-closed reason constant
# ---------------------------------------------------------------------------

_FAIL_CLOSED_REASON = (
    "unrecognized/unparseable tool-call schema — failing closed"
)


def _fail_closed_decision(reason: str, tool_call: Any = None) -> Decision:
    """Build a fail-closed DENY Decision with a safe reason.

    This is used when evaluate() encounters an input it cannot
    confidently parse or classify — the only safe posture is DENY.
    """
    return Decision(
        action=DecisionAction.DENY,
        risk_class=RiskClass.DESTRUCTIVE,  # worst-case assumption
        reason=reason,
        tool_name="unknown",
        normalized_args={},
    )


# ---------------------------------------------------------------------------
# Public API — the single entry point
# ---------------------------------------------------------------------------


async def evaluate(
    tool_call: Any,
    *,
    ledger_path: str = "./decisions.ldg",
) -> Decision:
    """Evaluate one tool-call through the full governance pipeline.

    Pipeline: normalize → classify → evaluate-policy → write-ledger → return.

    FAIL-CLOSED: This function NEVER raises.  For any input that cannot
    be confidently parsed and classified, it returns a DENY Decision.
    The default posture is deny: if we don't understand the call,
    we block it.

    This is the stateless convenience wrapper.  Every call creates a fresh
    ``Ledger`` at *ledger_path*.  For production use where you want a
    long-lived ledger, use ``toolguard.ToolGuard`` instead.

    Parameters
    ----------
    tool_call:
        Any value (dict, None, str, etc.).  Supported schemas:
        - MCP / generic: {"tool"|"name": str, "arguments"|"input"|"args"|"parameters": dict}
        - OpenAI: {"function": {"name": str, "arguments": <JSON string>}}
        - OpenAI top-level: {"arguments": <JSON string>}
        - Anthropic: {"name": str, "input": dict}
        Anything else returns a fail-closed DENY Decision.

    ledger_path:
        Path to the append-only decision ledger file.  Created on first
        write.  Defaults to ``"./decisions.ldg"`` in the current directory.

    Returns
    -------
    Decision
        The full policy outcome with ``action``, ``risk_class``, ``reason``,
        and chain-bound ``decision_id`` / ``prev_decision_id``.
        Always returns a Decision; never raises.
    """
    try:
        # Phase 1 — normalize (multi-schema, defense-in-depth)
        normalized = _normalize(tool_call)

        # Check for normalization failure
        if "fail_closed" in normalized:
            reason = normalized["fail_closed"]
            return _fail_closed_decision(reason, tool_call)

        # Phase 2 — classify
        risk = _classify_risk(normalized)

        # Phase 3 — policy evaluation
        action, reason = _evaluate_policy(normalized, risk)

        # Phase 4 — build and write decision
        decision = Decision(
            action=action,
            risk_class=risk,
            reason=reason,
            tool_name=normalized.get("tool", "unknown"),
            normalized_args=normalized.get("arguments", {}),
        )

        ledger = Ledger(ledger_path)
        return _write_ledger(decision, ledger, tool_call)

    except Exception as exc:
        logger.error(
            "evaluate() caught exception — failing closed: %s: %s",
            type(exc).__name__, exc,
        )
        return _fail_closed_decision(
            f"{_FAIL_CLOSED_REASON} (internal error: {type(exc).__name__})",
            tool_call,
        )


async def request_approval(
    decision: Decision,
    tool_call: dict[str, Any],
) -> Decision:
    """Await human approval for a decision that requires it.

    **v1 stub** — this is a no-op placeholder.  It returns the decision
    unchanged so agent runtimes that call it on every ``REQUIRE_APPROVAL``
    decision continue without modifying their control flow.

    In v2, this will integrate with a notification / UI / ticket system
    (Slack, Teams, PagerDuty, etc.) so a human can explicitly approve,
    reject, or escalate the pending action.

    Parameters
    ----------
    decision:
        The ``REQUIRE_APPROVAL`` decision that triggered the approval flow.
    tool_call:
        The original raw tool-call dict for full context.

    Returns
    -------
    Decision
        The same ``Decision`` object, unchanged (no-op in v1).
    """
    if decision.action != DecisionAction.REQUIRE_APPROVAL:
        logger.warning(
            "request_approval called for non-REQUIRE_APPROVAL decision "
            "(action=%s) — returning unchanged",
            decision.action.value,
        )

    return decision
