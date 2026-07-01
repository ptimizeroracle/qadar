"""Auto-deny approval broker — the safe default.

When no human is wired into the approval loop, REQUIRE_APPROVAL decisions
must become DENY.  This broker implements that default: every request
returns ``ApprovalOutcome.DENIED``, keeping the system fail-closed.

This is *define errors out of existence* (Ousterhout): the operator must
explicitly wire a real broker to enable human approval.  Until then,
the system is safe by construction — no accidental allow-gaps.
"""

from __future__ import annotations

from toolguard._decision import Decision
from toolguard.normalize import NormalizedCall
from toolguard.protocols import ApprovalOutcome


class AutoDeny:
    """Approval broker that denies every request — safe default.

    Every ``request()`` call returns ``ApprovalOutcome.DENIED``.
    No I/O, no side effects, no configuration.  Replace this with a
    real broker (e.g. ``WebhookApproval``) when a human is available
    to approve REQUIRE_APPROVAL decisions.
    """

    async def request(
        self, decision: Decision, call: NormalizedCall
    ) -> ApprovalOutcome:
        """Deny every approval request.

        Parameters
        ----------
        decision : Decision
            The REQUIRE_APPROVAL decision (ignored by this broker — all
            requests are denied regardless of content).
        call : NormalizedCall
            The normalized tool-call (ignored).

        Returns
        -------
        ApprovalOutcome
            Always ``ApprovalOutcome.DENIED``.
        """
        return ApprovalOutcome.DENIED


# Verify structural conformance at import time.
def _check_protocol() -> None:
    from toolguard.protocols import ApprovalBroker

    if not isinstance(AutoDeny(), ApprovalBroker):
        raise TypeError(
            "AutoDeny does not satisfy ApprovalBroker protocol — "
            "the request() signature may have changed"
        )


_check_protocol()
del _check_protocol
