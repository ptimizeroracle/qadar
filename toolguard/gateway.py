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
# Public API — the single entry point
# ---------------------------------------------------------------------------


async def evaluate(
    tool_call: dict[str, Any],
    *,
    ledger_path: str = "./decisions.ldg",
) -> Decision:
    """Evaluate one tool-call through the full governance pipeline.

    Pipeline: normalize → classify → evaluate-policy → write-ledger → return.

    This is the stateless convenience wrapper.  Every call creates a fresh
    ``Ledger`` at *ledger_path*.  For production use where you want a
    long-lived ledger, use ``toolguard.ToolGuard`` instead.

    Parameters
    ----------
    tool_call:
        A dict with at least ``"tool"`` (str) and ``"arguments"`` (dict)
        keys.  Optional: ``"caller"``, ``"session_id"``, ``"timestamp"``.
    ledger_path:
        Path to the append-only decision ledger file.  Created on first
        write.  Defaults to ``"./decisions.ldg"`` in the current directory.

    Returns
    -------
    Decision
        The full policy outcome with ``action``, ``risk_class``, ``reason``,
        and chain-bound ``decision_id`` / ``prev_decision_id``.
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
    )

    ledger = Ledger(ledger_path)
    return _write_ledger(decision, ledger, tool_call)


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
