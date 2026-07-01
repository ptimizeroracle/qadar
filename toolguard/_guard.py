"""ToolGuard deep module — the single public entry point.

Internals
---------
Every tool-call flows through five hidden modules:

1. normalize       — canonicalize the raw dict into a NormalizedCall.
2. risk            — classify the action into one of five RiskClass values.
3. policy (plugin) — PolicyEngine protocol; BuiltinPolicy by default.
4. approval        — ApprovalBroker protocol; AutoDeny by default.
5. ledger          — append-only, hash-chained decision record.

None of these are exposed to the caller.  The caller only sees::

    decision = await guard.evaluate(tool_call)

Plugins
-------
The Guard depends ONLY on the PolicyEngine and ApprovalBroker protocols
(``toolguard.protocols``), never on concrete implementations.  This is
the information-hiding boundary: policy rules and approval mechanisms
are volatile decisions hidden behind stable interfaces.

Backward compatibility
----------------------
``ToolGuard`` is kept as an alias for ``Guard`` so existing callers
that ``from toolguard import ToolGuard`` continue to work.
"""

from __future__ import annotations

import logging
from typing import Any

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass
from toolguard.auto_deny import AutoDeny
from toolguard.builtin_policy import BuiltinPolicy
from toolguard.ledger import Ledger
from toolguard.normalize import NormalizedCall
from toolguard.protocols import ApprovalBroker, ApprovalOutcome, PolicyEngine

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Fail-closed helpers
# ---------------------------------------------------------------------------

_FAIL_CLOSED_REASON = "unrecognized/unparseable tool-call schema — failing closed"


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
# Internal pipeline helpers (thin — delegate to the real modules)
# ---------------------------------------------------------------------------
#
# These exist so gateway.py can continue to reference them during
# the transition.  They are thin wrappers that delegate to the
# same modules Guard uses internally.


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


def _normalize_to_nc(tool_call: Any) -> NormalizedCall:
    """Normalize and return a NormalizedCall (used internally by Guard)."""
    from toolguard.normalize import normalize
    return normalize(tool_call)


def _classify_risk(normalized: dict[str, Any]) -> RiskClass:
    """Classify the action on the risk taxonomy.

    Delegates to toolguard.risk.classify() using the normalized
    command and arguments.
    """
    from toolguard.risk import classify

    nc = NormalizedCall(
        tool_name=normalized.get("tool", "unknown"),
        command=normalized.get("command", ""),
        original_args=normalized.get("arguments", {}),
    )
    return classify(nc)


def _classify_risk_from_nc(nc: NormalizedCall) -> RiskClass:
    """Classify a NormalizedCall directly (used internally by Guard)."""
    from toolguard.risk import classify
    return classify(nc)


def _evaluate_policy(
    normalized: dict[str, Any], risk: RiskClass
) -> tuple[DecisionAction, str]:
    """Evaluate built-in policy rules against the normalized call.

    Delegates to toolguard.policy.evaluate() for the real rule
    evaluation.
    """
    from toolguard.policy import evaluate as policy_evaluate

    nc = NormalizedCall(
        tool_name=normalized.get("tool", "unknown"),
        command=normalized.get("command", ""),
        original_args=normalized.get("arguments", {}),
    )
    decision = policy_evaluate(nc, risk)
    return decision.action, decision.reason


def _write_ledger(decision: Decision, ledger: Ledger, tool_call: dict[str, Any]) -> Decision:
    """Append a signed decision to the hash-chained ledger."""
    return ledger.append(decision, tool_call)


# ---------------------------------------------------------------------------
# Deep module — the only class callers need
# ---------------------------------------------------------------------------


class Guard:
    """Deterministic tool-call governance sidecar.

    The single public entrypoint.  Hides normalization, risk classification,
    policy evaluation, the human-approval loop, and ledger writes behind
    one method::

        guard = Guard()
        decision = await guard.evaluate({"tool": "shell", "arguments": {"cmd": "ls"}})

    Plugins are injected at construction time and hidden from callers::

        guard = Guard(
            policy=RegoPolicy("./policies"),
            approver=WebhookApproval("https://approvals.example.com"),
        )

    Guarantees (invariants — tested):
      - evaluate() NEVER returns ALLOW for a call it could not confidently
        parse (fail-closed).
      - evaluate() NEVER raises for ANY input; malformed input yields a
        fail-closed Decision.
      - Every returned Decision is appended to the ledger before it is returned.
      - The approval broker is invoked ONLY when policy returns REQUIRE_APPROVAL
        (the ALLOW / DENY common path skips it entirely).
    """

    def __init__(
        self,
        policy: PolicyEngine | None = None,
        approver: ApprovalBroker | None = None,
        ledger: Ledger | None = None,
    ) -> None:
        """Configure the guard with optional plugin overrides.

        Parameters
        ----------
        policy:
            A PolicyEngine implementation.  Defaults to ``BuiltinPolicy()``
            which wraps the built-in rule set (exfiltration→DENY,
            credential→DENY, destructive→REQUIRE_APPROVAL, reversible→ALLOW,
            read-only→ALLOW).
        approver:
            An ApprovalBroker implementation.  Defaults to ``AutoDeny()``
            which turns every REQUIRE_APPROVAL into DENY — safe by default
            until a human is wired in.
        ledger:
            A Ledger instance.  Defaults to ``Ledger("./decisions.ldg")``.
        """
        self._policy: PolicyEngine = policy if policy is not None else BuiltinPolicy()
        self._approver: ApprovalBroker = approver if approver is not None else AutoDeny()
        self._ledger: Ledger = ledger if ledger is not None else Ledger("./decisions.ldg")

    async def evaluate(self, tool_call: Any) -> Decision:
        """Evaluate one tool-call through the full governance pipeline.

        Pipeline::

            normalize → classify → policy.decide →
              (if REQUIRE_APPROVAL) approver.request →
              ledger.append → return

        The approval path is OFF the common case: only REQUIRE_APPROVAL
        decisions invoke the broker.  ALLOW and DENY skip it entirely.

        FAIL-CLOSED: This method NEVER raises.  For any input that cannot
        be confidently parsed, it returns a DENY Decision.

        Parameters
        ----------
        tool_call:
            Any value (dict, None, str, etc.).  Recognized schemas:
            - MCP / generic: {"tool"|"name": str, "arguments"|"input"|...: dict}
            - OpenAI: {"function": {"name": str, "arguments": <JSON string>}}
            - OpenAI top-level: {"arguments": <JSON string>}
            - Anthropic: {"name": str, "input": dict}

        Returns
        -------
        Decision
            The final, ledgered Decision with ``decision_id`` and
            ``prev_decision_id`` set by the hash chain.
        """
        try:
            # Phase 1 — normalize (multi-schema, defense-in-depth)
            nc = _normalize_to_nc(tool_call)
            if not nc.is_valid:
                return _fail_closed_decision(
                    nc._error or _FAIL_CLOSED_REASON, tool_call
                )

            # Phase 2 — classify
            risk = _classify_risk_from_nc(nc)

            # Phase 3 — policy evaluation (plugin — PolicyEngine protocol)
            decision = self._policy.decide(nc, risk)

            # Phase 4 — approval (OFF the common path; only for REQUIRE_APPROVAL)
            if decision.action == DecisionAction.REQUIRE_APPROVAL:
                outcome = await self._approver.request(decision, nc)
                if outcome == ApprovalOutcome.DENIED:
                    decision = Decision(
                        action=DecisionAction.DENY,
                        risk_class=decision.risk_class,
                        reason=(
                            f"{decision.reason} "
                            "(approval denied — no human available)"
                        ),
                        tool_name=decision.tool_name,
                        normalized_args=decision.normalized_args,
                    )

            # Phase 5 — ledger append and return
            return self._ledger.append(decision, tool_call)

        except Exception as exc:
            logger.error(
                "Guard.evaluate() caught exception — failing closed: %s: %s",
                type(exc).__name__, exc,
            )
            return _fail_closed_decision(
                f"{_FAIL_CLOSED_REASON} (internal error: {type(exc).__name__})",
                tool_call,
            )


# ---------------------------------------------------------------------------
# Backward-compatible alias
# ---------------------------------------------------------------------------

# ToolGuard is the pre-v0.3 name.  Keep it so existing callers
# (``from toolguard import ToolGuard``, README examples, etc.)
# continue to work without changes.
ToolGuard = Guard
