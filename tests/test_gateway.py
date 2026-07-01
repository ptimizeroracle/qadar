"""Integration tests for toolguard.gateway — the stateless entrypoint.

Every test verifies a specific behavioral contract of the gateway's
evaluate() function: the full normalize → classify → policy → ledger
pipeline, the approval stub, and the chain's continued integrity.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from toolguard._decision import DecisionAction
from toolguard._models import RiskClass
from toolguard.ledger import Ledger

# ---------------------------------------------------------------------------
# Regression articulations — what each test catches
# ---------------------------------------------------------------------------


def test_destructive_call_denied_with_auto_deny_and_ledger_entry_written():
    """Regression: a destructive shell command (rm -rf) must be DENIED
    by the default fail-closed gateway (AutoDeny) AND a ledger record
    must exist proving the decision was made.

    v1.1: gateway.evaluate() now defaults to AutoDeny — REQUIRE_APPROVAL
    from policy is turned into DENY.  This is the fail-closed default.
    Callers who want REQUIRE_APPROVAL returned unchanged must construct
    a Guard directly with AllowAll() as the approver.

    If this test fails, the pipeline is not intercepting irreversible
    destructive operations — a class of incident that has caused
    production data loss in agent runtimes (Cursor/Replit/PocketOS).
    """
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"

        destructive_call = {
            "tool": "shell",
            "arguments": {"cmd": "rm -rf /important/data"},
        }

        decision = asyncio.run(evaluate(destructive_call, ledger_path=str(ledger_path)))

        # Policy outcome: destructive → REQUIRE_APPROVAL → AutoDeny → DENY
        assert decision.action == DecisionAction.DENY, (
            f"Expected DENY for destructive rm -rf with AutoDeny, got {decision.action.value}"
        )
        assert decision.risk_class == RiskClass.DESTRUCTIVE

        # Ledger: file must exist with exactly one record
        assert ledger_path.exists(), "Ledger file not created"
        lines = ledger_path.read_text().strip().split("\n")
        assert len(lines) == 1, f"Expected 1 ledger record, got {len(lines)}"

        # Chain must verify
        ledger = Ledger(str(ledger_path))
        assert ledger.verify_chain(), "Hash chain broken after single destructive call"


def test_read_only_call_allowed_and_logged():
    """Regression: a read-only shell command (ls) must be ALLOWED
    and still recorded in the ledger for audit.

    If this fails, either the policy engine is over-blocking legitimate
    operations (breaking agent functionality), or the ledger isn't
    recording allowed actions (losing audit coverage).
    """
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"

        read_only_call = {
            "tool": "shell",
            "arguments": {"cmd": "ls -la"},
        }

        decision = asyncio.run(evaluate(read_only_call, ledger_path=str(ledger_path)))

        # Policy outcome
        assert decision.action == DecisionAction.ALLOW, (
            f"Expected ALLOW for read-only ls, got {decision.action.value}"
        )
        assert decision.risk_class == RiskClass.READ_ONLY

        # Ledger: file must exist with exactly one record
        assert ledger_path.exists(), "Ledger file not created"
        lines = ledger_path.read_text().strip().split("\n")
        assert len(lines) == 1, f"Expected 1 ledger record, got {len(lines)}"

        # Chain must verify
        ledger = Ledger(str(ledger_path))
        assert ledger.verify_chain(), "Hash chain broken after single read-only call"


def test_chain_verification_after_mixed_decisions():
    """Regression: after multiple decisions (ALLOW + DENY + DENY),
    the hash chain must remain intact — a broken chain means past
    decisions could be silently altered without detection.

    This test catches any bug where the gateway's internal Ledger
    state is lost or corrupted across multiple evaluate() calls.

    v1.1: gateway defaults to AutoDeny — the destructive call that was
    REQUIRE_APPROVAL in v1.0.x is now DENY.
    """
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        ledger_path_str = str(ledger_path)

        # First call: read-only → ALLOW
        decision1 = asyncio.run(
            evaluate(
                {"tool": "shell", "arguments": {"cmd": "ls"}},
                ledger_path=ledger_path_str,
            )
        )
        assert decision1.action == DecisionAction.ALLOW

        # Second call: destructive → REQUIRE_APPROVAL → AutoDeny → DENY
        decision2 = asyncio.run(
            evaluate(
                {"tool": "shell", "arguments": {"cmd": "rm -rf /tmp"}},
                ledger_path=ledger_path_str,
            )
        )
        assert decision2.action == DecisionAction.DENY

        # Third call: credential-touching → DENY
        decision3 = asyncio.run(
            evaluate(
                {"tool": "shell", "arguments": {"cmd": "cat .env"}},
                ledger_path=ledger_path_str,
            )
        )
        assert decision3.action == DecisionAction.DENY

        # Verify the chain across all three records
        ledger = Ledger(ledger_path_str)
        assert ledger.verify_chain(), "Hash chain broken after multiple mixed decisions"

        # Verify record count
        lines = ledger_path.read_text().strip().split("\n")
        assert len(lines) == 3, f"Expected 3 ledger records, got {len(lines)}"

        # Verify chain links: each decision_id should reference prev_decision_id
        import json

        records = [json.loads(line) for line in lines]
        assert records[0]["decision"]["prev_decision_id"] != "", (
            "First record must have prev_decision_id"
        )
        assert records[1]["prev_hash"] == records[0]["hash"], (
            "Chain link broken: record 1 prev != record 0 hash"
        )
        assert records[2]["prev_hash"] == records[1]["hash"], (
            "Chain link broken: record 2 prev != record 1 hash"
        )


def test_approval_stub_returns_pending_decision():
    """Regression: the request_approval() stub must exist and return
    a Decision whose action is REQUIRE_APPROVAL (unchanged) — it's a
    placeholder that the agent runtime will later replace with a real
    human-in-the-loop flow.

    If this test fails, the approval path is completely missing,
    making REQUIRE_APPROVAL decisions unresolvable.
    """
    from toolguard._decision import Decision
    from toolguard.gateway import request_approval

    decision = Decision(
        action=DecisionAction.REQUIRE_APPROVAL,
        risk_class=RiskClass.DESTRUCTIVE,
        reason="destructive action requires human approval: 'rm -rf /data'",
        tool_name="shell",
        normalized_args={"cmd": "rm -rf /data"},
    )
    call = {"tool": "shell", "arguments": {"cmd": "rm -rf /data"}}

    result = asyncio.run(request_approval(decision, call))

    # The stub should return the same decision unchanged (no-op placeholder)
    assert result is decision, "Approval stub should return the decision unchanged"
    assert result.action == DecisionAction.REQUIRE_APPROVAL, (
        "Approval stub must preserve REQUIRE_APPROVAL action"
    )


def test_evaluate_importable_from_toolguard():
    """Regression: the top-level package must expose evaluate() so
    callers can do ``from toolguard import evaluate``.

    This test catches missing or broken re-exports in __init__.py.
    """
    from toolguard import evaluate

    assert callable(evaluate), "toolguard.evaluate must be callable"
