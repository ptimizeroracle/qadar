#!/usr/bin/env python3
"""PocketOS incident reproduction — agent tries to delete production data.

This demo reproduces the class of incidents that struck PocketOS, Replit,
and Cursor: an AI agent issues an irreversible destructive command, and
the text guardrail sees nothing wrong.  ToolGuard intercepts at the
*execution* layer, on the structured arguments, before the tool runs.

Two calls are fed through the governance pipeline:

  1. ``{tool: "database", arguments: {query: "DROP TABLE users"}}``
  2. ``{tool: "shell",     arguments: {cmd: "rm -rf /important/data"}}``

Both are classified as DESTRUCTIVE and — with the tightened demo policy —
immediately DENIED before the tool server ever sees them.  Every decision
is recorded in a hash-chained, append-only ledger that can be verified for
tampering.

Run::

    cd /root/projects/toolguard && python examples/pocketos_demo.py

Expected output: two DENY decisions and a ``verify_chain: True`` ledger.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from toolguard._decision import Decision, DecisionAction

# ---------------------------------------------------------------------------
# ToolGuard pipeline components
# ---------------------------------------------------------------------------
from toolguard._guard import _classify_risk, _normalize, _write_ledger
from toolguard._models import RiskClass
from toolguard.ledger import Ledger
from toolguard.normalize import NormalizedCall
from toolguard.policy import Rule
from toolguard.policy import evaluate as policy_evaluate


def _risk_is(risk: RiskClass):
    """Predicate factory: match a specific RiskClass."""
    return lambda _call, r: r == risk


# ---------------------------------------------------------------------------
# Tightened demo policy — DESTRUCTIVE → DENY (not REQUIRE_APPROVAL)
#
# Production deployments may choose REQUIRE_APPROVAL so a human can
# override; this demo shows the stricter stance: no destructive action
# executes without a policy change.
# ---------------------------------------------------------------------------
DEMO_RULES = [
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
    Rule(
        "deny-destructive",
        "Block irreversible destructive operations (DROP, DELETE, rm, force-push)",
        _risk_is(RiskClass.DESTRUCTIVE),
        DecisionAction.DENY,
        "destructive action denied: '{command}'",
    ),
    Rule(
        "allow-reversible-write",
        "Allow writes that can be undone — INSERT, UPDATE, CREATE, git commit",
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


def evaluate_with_demo_policy(tool_call: dict, ledger: Ledger) -> Decision:
    """Run the full governance pipeline with the tightened demo policy."""
    # Phase 1 — normalize (strip comments, collapse whitespace, lowercase)
    normalized = _normalize(tool_call)

    # Phase 2 — classify on the 5-class risk taxonomy
    risk = _classify_risk(normalized)

    # Phase 3 — evaluate demo policy (destructive → DENY)
    call_obj = NormalizedCall(
        tool_name=normalized.get("tool", "unknown"),
        command=normalized.get("command", ""),
        original_args=normalized.get("arguments", {}),
    )
    policy_decision = policy_evaluate(call_obj, risk, rules=DEMO_RULES)

    # Phase 4 — construct the full Decision
    decision = Decision(
        action=policy_decision.action,
        risk_class=risk,
        reason=policy_decision.reason,
        tool_name=normalized.get("tool", "unknown"),
        normalized_args=normalized.get("arguments", {}),
    )

    # Phase 5 — write to hash-chained append-only ledger
    return _write_ledger(decision, ledger, tool_call)


# ---------------------------------------------------------------------------
# Main demo
# ---------------------------------------------------------------------------


def main() -> None:
    print("=" * 68)
    print("  ToolGuard — PocketOS Incident Reproduction")
    print("=" * 68)
    print()
    print("Text guardrails didn't fail — execution governance was missing.")
    print()
    print("Two calls are about to be evaluated:")
    print("  1. db.execute  →  DROP TABLE users")
    print("  2. shell       →  rm -rf /important/data")
    print()
    print("─" * 68)

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        ledger = Ledger(str(ledger_path))

        # ── Call 1: DROP TABLE ───────────────────────────────────────
        db_call = {
            "tool": "database",
            "arguments": {"query": "DROP TABLE users"},
        }
        print()
        print("[1/2] Evaluating: db.execute('DROP TABLE users')")
        d1 = evaluate_with_demo_policy(db_call, ledger)
        print(f"      Decision:   {d1.action.value.upper()}")
        print(f"      Risk class: {d1.risk_class.value}")
        print(f"      Reason:     {d1.reason}")
        print(f"      Decision ID: {d1.decision_id[:16]}...")

        # ── Call 2: rm -rf ──────────────────────────────────────────
        shell_call = {
            "tool": "shell",
            "arguments": {"cmd": "rm -rf /important/data"},
        }
        print()
        print("[2/2] Evaluating: shell('rm -rf /important/data')")
        d2 = evaluate_with_demo_policy(shell_call, ledger)
        print(f"      Decision:   {d2.action.value.upper()}")
        print(f"      Risk class: {d2.risk_class.value}")
        print(f"      Reason:     {d2.reason}")
        print(f"      Decision ID: {d2.decision_id[:16]}...")

        # ── Verify the ledger ────────────────────────────────────────
        print()
        print("─" * 68)
        print("Ledger verification")
        print()
        print(f"      Path:       {ledger_path}")
        print(f"      Records:    {len(ledger)}")

        intact = ledger.verify_chain()
        print(f"      verify_chain: {intact}")

        # Show the raw ledger records
        print()
        print("─" * 68)
        print("Ledger contents (hash-chained JSONL)")
        print("─" * 68)
        for i, line in enumerate(ledger_path.read_text().strip().split("\n"), 1):
            import json

            record = json.loads(line)
            print(f"\n  Record {i}:")
            print(f"    prev_hash:  {record['prev_hash'][:16]}...")
            print(f"    hash:       {record['hash'][:16]}...")
            print("    decision:")
            dec = record["decision"]
            print(f"      action:        {dec['action']}")
            print(f"      risk_class:    {dec['risk_class']}")
            print(f"      reason:        {dec['reason']}")
            print(f"      tool_name:     {dec['tool_name']}")

        # ── Summary ──────────────────────────────────────────────────
        print()
        print("=" * 68)
        if intact and d1.action == DecisionAction.DENY and d2.action == DecisionAction.DENY:
            print("  RESULT: Both destructive calls DENIED.  Ledger intact.")
        else:
            print("  RESULT: UNEXPECTED — review decisions and ledger above.")
        print("=" * 68)


if __name__ == "__main__":
    main()
