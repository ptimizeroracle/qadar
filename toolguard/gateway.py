"""ToolGuard gateway — stateless convenience wrapper over Guard.

This module provides the simplest possible integration path::

    from toolguard.gateway import evaluate

    decision = await evaluate({"tool": "shell", "arguments": {"cmd": "ls"}})
    if decision.action == DecisionAction.ALLOW:
        execute(decision)

The ``evaluate()`` function is a thin async wrapper over ``Guard().evaluate()``
(the default Guard with BuiltinPolicy + AutoDeny).  For custom policy engines
or approval brokers, construct a ``Guard`` directly from ``toolguard._guard``.

FAIL-CLOSED GUARANTEE
---------------------
evaluate() NEVER raises.  For any input — None, non-dict, malformed
schema, unparseable JSON, internal errors — it returns a DENY Decision
with a reason explaining why the call was blocked.  The default posture
is fail-closed: if we cannot confidently parse and classify a tool-call,
we deny it.  A governance tool that fails open is worse than useless.

The ``request_approval()`` function is a legacy stub kept for backward
compatibility.  In v0.3+, the approval path is handled inside Guard
via the ApprovalBroker protocol.
"""

from __future__ import annotations

import logging
from typing import Any

from toolguard._decision import Decision, DecisionAction
from toolguard._guard import Guard
from toolguard.ledger import Ledger
from toolguard.normalize import NormalizedCall
from toolguard.protocols import ApprovalOutcome

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Pass-through approval broker — preserves v0.2 no-op stub behavior
# ---------------------------------------------------------------------------


class _PassThroughBroker:
    """Approval broker that always returns APPROVED.

    This preserves the v0.2 behavior where ``request_approval()`` was a
    no-op stub and REQUIRE_APPROVAL decisions were returned unchanged to
    the caller.  The legacy ``gateway.evaluate()`` uses this broker so
    that REQUIRE_APPROVAL is observable; the default ``Guard`` uses
    ``AutoDeny`` which is fail-closed.
    """

    async def request(
        self, decision: Decision, call: NormalizedCall
    ) -> ApprovalOutcome:
        return ApprovalOutcome.APPROVED


# ---------------------------------------------------------------------------
# Public API — the single entry point
# ---------------------------------------------------------------------------


async def evaluate(
    tool_call: Any,
    *,
    ledger_path: str = "./decisions.ldg",
) -> Decision:
    """Evaluate one tool-call through the full governance pipeline.

    Thin wrapper over ``Guard().evaluate()`` — creates a default Guard
    with ``BuiltinPolicy`` and a pass-through approval broker (REQUIRE_APPROVAL
    is returned unchanged, matching the v0.2 no-op stub).  Callers that
    want the fail-closed AutoDeny should construct a ``Guard`` directly.

    Pipeline: normalize → classify → policy.decide →
              (if REQUIRE_APPROVAL) approver.request →
              ledger.append → return.

    FAIL-CLOSED: This function NEVER raises.  For any input that cannot
    be confidently parsed and classified, it returns a DENY Decision.
    The default posture is deny: if we don't understand the call,
    we block it.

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
    guard = Guard(ledger=Ledger(ledger_path), approver=_PassThroughBroker())
    return await guard.evaluate(tool_call)


async def request_approval(
    decision: Decision,
    tool_call: dict[str, Any],
) -> Decision:
    """Legacy approval stub — kept for backward compatibility.

    **Deprecated in v0.3+.**  The approval path is now handled inside
    ``Guard.evaluate()`` via the ``ApprovalBroker`` protocol.  This
    function exists so pre-v0.3 callers that invoke it directly on
    every ``REQUIRE_APPROVAL`` decision don't break.

    Parameters
    ----------
    decision:
        The ``REQUIRE_APPROVAL`` decision (or any decision — this stub
        returns it unchanged).
    tool_call:
        The original raw tool-call dict (ignored).

    Returns
    -------
    Decision
        The same ``Decision`` object, unchanged (no-op).
    """
    if decision.action != DecisionAction.REQUIRE_APPROVAL:
        logger.warning(
            "request_approval called for non-REQUIRE_APPROVAL decision "
            "(action=%s) — returning unchanged",
            decision.action.value,
        )

    return decision
