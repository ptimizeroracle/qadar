"""Decision type — the single output of ToolGuard.evaluate().

Every tool-call invocation produces exactly one Decision, which is
simultaneously returned to the caller, written to the append-only ledger,
and (optionally) emitted as an OpenTelemetry span.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from toolguard._models import RiskClass


class DecisionAction(Enum):
    """The three possible outcomes of a policy evaluation."""

    ALLOW = "allow"
    REQUIRE_APPROVAL = "require-approval"
    DENY = "deny"


@dataclass(frozen=True)
class Decision:
    """Immutable result of evaluating a tool-call against policy.

    Frozen by design: once written to the ledger, a decision must not change.
    """

    action: DecisionAction
    risk_class: RiskClass  # forward ref; resolved at import
    reason: str  # human-readable policy explanation
    tool_name: str
    normalized_args: dict[str, Any]  # canonical form after normalization
    decision_id: str = field(default="")  # set by ledger on write
    prev_decision_id: str = field(default="")  # hash-chain link

    def compute_id(self) -> str:
        """Derive a stable decision identifier from the call content.

        The id is a SHA-256 hex digest of (timestamp, tool_name,
        action, risk_class, reason).  It is NOT a sequential counter
        — it can be computed before the ledger write, making the ledger
        append-only and tamper-evident.
        """
        payload = json.dumps(
            {
                "ts": int(time.time() * 1_000_000),  # microsecond epoch
                "tool": self.tool_name,
                "action": self.action.value,
                "risk": self.risk_class.value,
                "reason": self.reason,
            },
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode()).hexdigest()
