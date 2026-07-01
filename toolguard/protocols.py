"""Plugin protocols for ToolGuard — the volatile decisions live here.

These are the two extension points behind Guard.  Guard depends ONLY on
these protocols, never on concrete implementations — the policy engine
and approval broker are ordinary constructor arguments that can be
swapped without Guard knowing which one is active.

Protocols are structural (PEP 544): any object with the right method
signatures satisfies the protocol without subclassing.
"""

from __future__ import annotations

from enum import Enum
from typing import Protocol, runtime_checkable

from toolguard._decision import Decision
from toolguard._models import RiskClass
from toolguard.normalize import NormalizedCall


# ---------------------------------------------------------------------------
# ApprovalOutcome — the result of the human-in-the-loop path
# ---------------------------------------------------------------------------


class ApprovalOutcome(Enum):
    """Whether a human approved or denied a REQUIRE_APPROVAL decision.

    Only two outcomes exist: APPROVED or DENIED.  There is no timeout/
    timeout-is-deny distinction at this level — the broker hides that
    choice, and Guard only sees the final outcome.
    """

    APPROVED = "approved"
    DENIED = "denied"


# ---------------------------------------------------------------------------
# PolicyEngine protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class PolicyEngine(Protocol):
    """Pure, deterministic policy evaluation — no I/O, no side effects.

    Given a normalized tool-call and its risk class, return a Decision.
    The Decision's ``action`` field drives what happens next in Guard:

    - ALLOW              → call proceeds; ledger append.
    - DENY               → call is blocked; ledger append.
    - REQUIRE_APPROVAL   → Guard invokes the ApprovalBroker before resolving.

    Implementations:
      - ``BuiltinPolicy`` — the zero-dep default (wraps toolguard.policy).
      - ``RegoPolicy`` — OPA/Rego via regorus (future).
    """

    def decide(self, call: NormalizedCall, risk: RiskClass) -> Decision:
        """Return a Decision for *call* classified at *risk*."""
        ...


# ---------------------------------------------------------------------------
# ApprovalBroker protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class ApprovalBroker(Protocol):
    """Human-in-the-loop approval resolution.

    Guard invokes the broker ONLY when a PolicyEngine returns
    REQUIRE_APPROVAL — the common path (ALLOW / DENY) skips this
    entirely, keeping the fast path short.

    Brokers MUST fail closed: on timeout, transport error, or ambiguous
    response, return ``ApprovalOutcome.DENIED``.

    Implementations:
      - ``AutoDeny`` — default.  No human wired ⇒ REQUIRE_APPROVAL becomes DENY.
      - ``WebhookApproval`` — POSTs to an external approver endpoint (future).
      - ``CliApproval`` — prompts on a local control channel (future).
    """

    async def request(
        self, decision: Decision, call: NormalizedCall
    ) -> ApprovalOutcome:
        """Resolve a REQUIRE_APPROVAL decision to APPROVED or DENIED."""
        ...
