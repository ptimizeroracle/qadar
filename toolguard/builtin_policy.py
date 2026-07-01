"""Built-in default PolicyEngine — wraps the existing rule set.

This is the zero-dependency default that Guard wires when no custom
PolicyEngine is provided.  It delegates to ``toolguard.policy.evaluate()``
(the existing pure-function rule engine) and translates the narrower
``policy.Decision`` into a full ``toolguard.Decision``.
"""

from __future__ import annotations

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass
from toolguard.normalize import NormalizedCall


class BuiltinPolicy:
    """Default policy engine wrapping the built-in rule set.

    Pure, deterministic, zero I/O.  Same rules as v0.2's default:
    - EXFILTRATION → DENY
    - CREDENTIAL_TOUCHING → DENY
    - DESTRUCTIVE → REQUIRE_APPROVAL
    - REVERSIBLE_WRITE → ALLOW
    - READ_ONLY → ALLOW

    This class satisfies the ``PolicyEngine`` protocol structurally
    (no subclassing needed — duck-typing via ``decide()``).
    """

    def decide(self, call: NormalizedCall, risk: RiskClass) -> Decision:
        """Evaluate *call* at *risk* against the built-in rule set.

        Parameters
        ----------
        call : NormalizedCall
            The canonicalized tool-call from normalization.
        risk : RiskClass
            The deterministic classification from the risk module.

        Returns
        -------
        Decision
            A frozen Decision with ``action``, ``risk_class``, ``reason``,
            ``tool_name``, and ``normalized_args`` populated.  Ledger
            fields (``decision_id``, ``prev_decision_id``) are empty —
            the Guard fills them on ledger append.
        """
        from toolguard.policy import evaluate as _policy_evaluate

        result = _policy_evaluate(call, risk)

        return Decision(
            action=result.action,
            risk_class=risk,
            reason=result.reason,
            tool_name=call.tool_name,
            normalized_args=call.original_args,
        )


# Verify structural conformance at import time (fail-fast on mismatch).
def _check_protocol() -> None:
    from toolguard.protocols import PolicyEngine

    if not isinstance(BuiltinPolicy(), PolicyEngine):
        raise TypeError(
            "BuiltinPolicy does not satisfy PolicyEngine protocol — "
            "the decide() signature may have changed"
        )


_check_protocol()
del _check_protocol
