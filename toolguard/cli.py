"""ToolGuard CLI — deterministic tool-call governance sidecar.

Usage::

    toolguard check '{"tool":"shell","arguments":{"cmd":"ls"}}'
    toolguard check --policy rego:policies/default.rego '{"tool":"shell","arguments":{"cmd":"rm -rf /"}}'
    toolguard check --policy builtin '{"tool":"database","arguments":{"query":"SELECT 1"}}'
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from toolguard._decision import DecisionAction
from toolguard._guard import Guard
from toolguard.builtin_policy import BuiltinPolicy
from toolguard.rego_policy import RegoPolicy


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="toolguard",
        description="Deterministic tool-call / MCP governance sidecar",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ── check ──────────────────────────────────────────────────────
    check = sub.add_parser(
        "check",
        help="Evaluate a tool-call through the governance pipeline",
    )
    check.add_argument(
        "tool_call",
        help="Tool-call as a JSON string (e.g. '{\"tool\":\"shell\",\"arguments\":{\"cmd\":\"ls\"}}')",
    )
    check.add_argument(
        "--policy",
        default="builtin",
        help=(
            "Policy engine to use.  'builtin' (default) uses the built-in "
            "rule set.  'rego:path/to/policy.rego' evaluates a Rego policy "
            "(requires opa on $PATH, or falls back to the built-in parser)."
        ),
    )
    check.add_argument(
        "--ledger",
        default="./decisions.ldg",
        help="Path to the append-only decision ledger (default: ./decisions.ldg)",
    )
    check.add_argument(
        "--json",
        action="store_true",
        help="Output the full Decision as JSON (default: human-readable)",
    )
    check.add_argument(
        "--exit-code",
        action="store_true",
        help="Set exit code based on decision: 0=ALLOW, 1=REQUIRE_APPROVAL, 2=DENY",
    )

    # ── verify-ledger ──────────────────────────────────────────────
    verify = sub.add_parser(
        "verify-ledger",
        help="Verify the integrity of a decision ledger",
    )
    verify.add_argument(
        "ledger_path",
        help="Path to the ledger file to verify",
    )

    # ── serve ──────────────────────────────────────────────────────
    serve = sub.add_parser(
        "serve",
        help="Run the ToolGuard MCP proxy server",
    )
    serve.add_argument(
        "--upstream",
        required=True,
        help=(
            "Upstream MCP server as a shell command "
            "(e.g. 'python3 upstream_server.py') "
            "or a streamable HTTP URL (e.g. 'http://localhost:8000/mcp')"
        ),
    )
    serve.add_argument(
        "--policy",
        default="builtin",
        help="Policy engine: 'builtin' (default) or 'rego:<path>'",
    )
    serve.add_argument(
        "--approve",
        default="auto",
        help=(
            "Approval broker: 'auto' (default, fail-closed AutoDeny), "
            "'webhook:<url>', or 'cli'"
        ),
    )
    serve.add_argument(
        "--ledger",
        default="./decisions.ldg",
        help="Path to the append-only decision ledger (default: ./decisions.ldg)",
    )

    return parser


def _resolve_policy(policy_spec: str):
    """Parse a policy spec string and return a PolicyEngine instance.

    Supported specs:
        - ``builtin``           → BuiltinPolicy()
        - ``rego:<path>``       → RegoPolicy(<path>)
    """
    if policy_spec == "builtin":
        return BuiltinPolicy()

    if policy_spec.startswith("rego:"):
        rego_path = policy_spec[5:]
        return RegoPolicy(rego_path)

    # Try as a .rego file path
    candidate = Path(policy_spec)
    if candidate.suffix == ".rego" and candidate.is_file():
        return RegoPolicy(policy_spec)

    raise ValueError(
        f"Unknown policy spec: {policy_spec!r}. "
        "Use 'builtin' or 'rego:path/to/policy.rego'."
    )


def _format_decision(decision, as_json: bool = False) -> str:
    """Format a Decision for CLI output."""
    if as_json:
        return json.dumps(
            {
                "action": decision.action.value,
                "risk_class": decision.risk_class.value,
                "reason": decision.reason,
                "tool_name": decision.tool_name,
                "decision_id": decision.decision_id,
                "prev_decision_id": decision.prev_decision_id,
            },
            indent=2,
        )

    # Human-readable output
    icon = {
        DecisionAction.ALLOW: "✓",
        DecisionAction.REQUIRE_APPROVAL: "⚠",
        DecisionAction.DENY: "✗",
    }.get(decision.action, "?")

    return (
        f"{icon} {decision.action.value.upper()}\n"
        f"   tool:       {decision.tool_name}\n"
        f"   risk_class: {decision.risk_class.value}\n"
        f"   reason:     {decision.reason}\n"
        f"   decision:   {decision.decision_id[:16] if decision.decision_id else '(pending)'}"
    )


def _exit_code(action: DecisionAction) -> int:
    return {
        DecisionAction.ALLOW: 0,
        DecisionAction.REQUIRE_APPROVAL: 1,
        DecisionAction.DENY: 2,
    }.get(action, 2)


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``toolguard`` CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        return _cmd_check(args)

    if args.command == "verify-ledger":
        return _cmd_verify_ledger(args)

    if args.command == "serve":
        return _cmd_serve(args)

    parser.print_help()
    return 1


def _cmd_check(args) -> int:
    """Handle the ``check`` subcommand."""
    # Parse the tool-call JSON
    try:
        tool_call: Any = json.loads(args.tool_call)
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON: {exc}", file=sys.stderr)
        return 2

    # Resolve policy engine
    try:
        policy = _resolve_policy(args.policy)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    # Evaluate
    from toolguard.ledger import Ledger

    guard = Guard(policy=policy, ledger=Ledger(args.ledger))
    decision = asyncio.run(guard.evaluate(tool_call))

    # Output
    print(_format_decision(decision, as_json=args.json))

    if args.exit_code:
        return _exit_code(decision.action)
    return 0


def _cmd_verify_ledger(args) -> int:
    """Handle the ``verify-ledger`` subcommand."""
    from toolguard.ledger import Ledger

    ledger = Ledger(args.ledger_path)
    intact = ledger.verify_chain()

    if intact:
        print(f"Ledger integrity OK: {args.ledger_path}")
        return 0
    else:
        print(f"Ledger TAMPERED: {args.ledger_path}", file=sys.stderr)
        return 1


def _cmd_serve(args) -> int:
    """Handle the ``serve`` subcommand — run the MCP proxy."""
    try:
        from toolguard._serve import run_serve

        # Resolve approval broker
        approver = _resolve_approver(args.approve)

        asyncio.run(
            run_serve(
                upstream_spec=args.upstream,
                policy_spec=args.policy,
                approver=approver,
                ledger_path=args.ledger,
            )
        )
        return 0
    except ImportError as exc:
        print(
            f"Error: {exc}.  Install with: pip install toolguard[mcp]",
            file=sys.stderr,
        )
        return 2
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _resolve_approver(approve_spec: str):
    """Parse an approve spec string and return an ApprovalBroker instance.

    Supported specs:
        - ``auto``     → AutoDeny()
        - ``webhook:<url>`` → WebhookApproval(<url>)
        - ``cli``      → CliApproval()
    """
    if approve_spec == "auto":
        from toolguard.auto_deny import AutoDeny
        return AutoDeny()

    if approve_spec.startswith("webhook:"):
        url = approve_spec[8:]
        from toolguard.webhook import WebhookApproval
        return WebhookApproval(url)

    if approve_spec == "cli":
        from toolguard.cli_approval import CliApproval
        return CliApproval()

    raise ValueError(
        f"Unknown approve spec: {approve_spec!r}. "
        "Use 'auto', 'webhook:<url>', or 'cli'."
    )


if __name__ == "__main__":
    sys.exit(main())
