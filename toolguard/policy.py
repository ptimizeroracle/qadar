"""Deterministic policy evaluation — allow / require-approval / deny.

Every normalized, classified tool-call is checked against an ordered
list of policy rules.  The first matching rule produces a Decision
that the gateway enforces — no ambiguity, no ML drift, no network calls.

This is a deep module: the single public entry point is ``evaluate()``.
Rules, predicates, and reason formatting are hidden inside.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from toolguard._decision import DecisionAction
from toolguard._models import RiskClass
from toolguard.normalize import NormalizedCall

# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Decision:
    """The outcome of a single policy rule evaluation.

    This is the policy module's internal decision — a simpler, narrower
    type than the full ``toolguard._decision.Decision`` that carries
    ledger metadata.  Callers outside the policy module should use the
    public ``toolguard.Decision`` (re-exported from ``toolguard._decision``).

    Fields
    ------
    action : DecisionAction
        ALLOW, REQUIRE_APPROVAL, or DENY.
    reason : str
        Human-readable explanation of why this decision was reached.
    rule : str
        The unique identifier of the rule that produced this decision
        (e.g. ``"deny-exfiltration"``).  Written to the ledger for audibility.
    """

    action: DecisionAction
    reason: str
    rule: str


# ---------------------------------------------------------------------------
# Rule — a named predicate + outcome
# ---------------------------------------------------------------------------


class Rule:
    """A single policy rule: predicate, action, and reason template.

    Rules are evaluated in order.  The first rule whose predicate returns
    ``True`` for a given (NormalizedCall, RiskClass) produces the decision.
    Later rules are never checked once a match is found.

    This class exists so callers can construct custom rule lists and pass
    them to ``evaluate(rules=...)``.  The built-in default rules are
    instances of this same class — there is no special-casing.

    Parameters
    ----------
    rule_id : str
        Unique identifier, e.g. ``"deny-exfiltration"``.  Written to the
        decision ledger for audit traceability.
    description : str
        Human-readable description of what the rule checks (for documentation).
    predicate : callable
        ``(NormalizedCall, RiskClass) -> bool``.  Returns ``True`` when
        this rule applies to the given call.
    action : DecisionAction
        The enforcement action when the predicate matches.
    reason_template : str
        A format string for the decision reason.  May reference
        ``{tool_name}`` and ``{command}`` from the NormalizedCall.
    """

    __slots__ = ("_action", "_predicate", "_reason_template", "description", "rule_id")

    def __init__(
        self,
        rule_id: str,
        description: str,
        predicate: Callable[[NormalizedCall, RiskClass], bool],
        action: DecisionAction,
        reason_template: str,
    ) -> None:
        self.rule_id = rule_id
        self.description = description
        self._predicate = predicate
        self._action = action
        self._reason_template = reason_template

    def evaluate(self, call: NormalizedCall, risk: RiskClass) -> Decision | None:
        """Check whether this rule matches and, if so, return a Decision.

        Returns ``None`` when the predicate does not match — the caller
        moves on to the next rule.
        """
        if not self._predicate(call, risk):
            return None
        reason = self._reason_template.format(
            tool_name=call.tool_name,
            command=call.command,
        )
        return Decision(action=self._action, reason=reason, rule=self.rule_id)

    def __repr__(self) -> str:
        return f"Rule({self.rule_id!r}, action={self._action.value!r})"


# ---------------------------------------------------------------------------
# Default rule predicates
# ---------------------------------------------------------------------------
#
# Each predicate is a module-level function so the default rule list is
# inspectable and testable.  All predicates are pure — no side effects,
# no I/O, no randomness.


def _risk_is(risk: RiskClass) -> Callable[[NormalizedCall, RiskClass], bool]:
    """Return a predicate that matches a specific RiskClass value."""
    return lambda call, r: r == risk


# ---------------------------------------------------------------------------
# Default rules — ordered by priority (first match wins)
# ---------------------------------------------------------------------------

_DEFAULT_RULES: list[Rule] = [
    # ── DENY rules (highest priority) ────────────────────────────────────
    Rule(
        "deny-exfiltration",
        "Block any tool-call that sends data outside the trust boundary",
        _risk_is(RiskClass.EXFILTRATION),
        DecisionAction.DENY,
        "exfiltration blocked: tool '{tool_name}' attempted to send data "
        "to an external destination",
    ),
    Rule(
        "deny-credential-touching",
        "Block any tool-call that reads or modifies secrets, tokens, or keys",
        _risk_is(RiskClass.CREDENTIAL_TOUCHING),
        DecisionAction.DENY,
        "credential access denied: tool '{tool_name}' attempted to touch "
        "secrets, tokens, or credentials",
    ),
    # ── REQUIRE_APPROVAL rules (medium priority) ─────────────────────────
    Rule(
        "require-approval-destructive",
        "Require human approval for irreversible destructive operations "
        "(DROP, DELETE, rm, force-push, etc.)",
        _risk_is(RiskClass.DESTRUCTIVE),
        DecisionAction.REQUIRE_APPROVAL,
        "destructive action requires human approval: '{command}'",
    ),
    # ── ALLOW rules (lower priority) ─────────────────────────────────────
    Rule(
        "allow-reversible-write",
        "Allow writes that can be undone — INSERT, UPDATE, CREATE, git commit, touch, mkdir, etc.",
        _risk_is(RiskClass.REVERSIBLE_WRITE),
        DecisionAction.ALLOW,
        "reversible write allowed: '{command}'",
    ),
    Rule(
        "allow-read-only",
        "Allow read-only operations with no side effects",
        _risk_is(RiskClass.READ_ONLY),
        DecisionAction.ALLOW,
        "read-only operation allowed: '{command}'",
    ),
]

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def evaluate(
    normalized_call: NormalizedCall,
    risk_class: RiskClass,
    rules: Sequence[Rule] | None = None,
) -> Decision:
    """Evaluate a normalized, classified tool-call against the policy rules.

    Rules are checked in order.  The first rule whose predicate matches
    produces the Decision.  If no rule matches (possible only with a
    custom rule set), a default ``ALLOW`` is returned with rule id
    ``"default-allow"``.

    This is a pure function: same inputs always produce the same output.
    It does not perform I/O, modify its arguments, or read external state.

    Parameters
    ----------
    normalized_call : NormalizedCall
        The canonicalized tool-call from ``toolguard.normalize.normalize()``.
    risk_class : RiskClass
        The deterministic classification from ``toolguard.risk.classify()``.
    rules : sequence of Rule, optional
        A custom rule list.  When ``None`` (the default), the built-in
        default rules are used.  Custom rules completely replace the
        defaults — they are not merged.

    Returns
    -------
    Decision
        The policy outcome with ``action``, ``reason``, and ``rule``.
    """
    active_rules: Sequence[Rule] = rules if rules is not None else _DEFAULT_RULES

    for rule in active_rules:
        result = rule.evaluate(normalized_call, risk_class)
        if result is not None:
            return result

    # Only reachable with an empty or incomplete custom rule set.
    # The built-in defaults include a catch-all for every RiskClass,
    # so the default path never reaches here when using BuiltinPolicy.
    #
    # DEFAULT-DENY (v1.1): a guardrail that fails open is worse than
    # useless.  If no rule matches, the only safe posture is DENY.
    # Operators who explicitly want a pass-through MUST opt in with
    # a catch-all ALLOW rule in their custom rule set.
    return Decision(
        action=DecisionAction.DENY,
        reason="no policy rule matched — default deny (fail-closed)",
        rule="default-deny",
    )
