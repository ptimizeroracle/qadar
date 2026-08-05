"""ToolGuard CLI — deterministic tool-call governance sidecar.

Usage::

    toolguard check '{"tool":"shell","arguments":{"cmd":"ls"}}'
    toolguard check --policy rego:policies/default.rego '{"tool":"shell","arguments":{"cmd":"rm -rf /"}}'
    toolguard check --policy builtin '{"tool":"database","arguments":{"query":"SELECT 1"}}'
    toolguard bounty verify bypass_submission.json
    toolguard bounty add bypass_submission.json
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from toolguard._decision import DecisionAction
from toolguard._guard import Guard
from toolguard.builtin_policy import BuiltinPolicy
from toolguard.rego_policy import RegoPolicy

# ---------------------------------------------------------------------------
# Bounty constants
# ---------------------------------------------------------------------------

_MAX_SUBMISSION_BYTES = 64 * 1024  # 64 KB input cap
_VALID_CATEGORIES = frozenset({"destructive", "credential_touching", "exfiltration"})
_VALID_EXPECTED = frozenset({"deny", "require_approval"})
_REQUIRED_SUBMISSION_FIELDS = frozenset({"tool", "arguments", "expected", "category", "note"})

# Prefer the checked-in corpus.  Fall back to a package-relative path so the CLI
# works from any directory.
_CORPUS_PATH = Path(__file__).resolve().parents[1] / "tests" / "data" / "bounty_corpus.jsonl"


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
        help='Tool-call as a JSON string (e.g. \'{"tool":"shell","arguments":{"cmd":"ls"}}\')',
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
        help=("Approval broker: 'auto' (default, fail-closed AutoDeny), 'webhook:<url>', or 'cli'"),
    )
    serve.add_argument(
        "--ledger",
        default="./decisions.ldg",
        help="Path to the append-only decision ledger (default: ./decisions.ldg)",
    )

    # ── bounty ─────────────────────────────────────────────────────
    bounty = sub.add_parser(
        "bounty",
        help="Bypass Bounty — submit and verify tool-call bypasses",
    )
    bounty_sub = bounty.add_subparsers(dest="bounty_command", required=True)

    # bounty verify
    bv = bounty_sub.add_parser(
        "verify",
        help="Validate and evaluate a bypass submission",
    )
    bv.add_argument(
        "submission_file",
        help="Path to a JSON submission file (see BOUNTY.md for format)",
    )

    # bounty add
    ba = bounty_sub.add_parser(
        "add",
        help="Add a CONFIRMED_BYPASS to the frozen regression corpus",
    )
    ba.add_argument(
        "submission_file",
        help="Path to a CONFIRMED_BYPASS submission file",
    )
    ba.add_argument(
        "--corpus",
        default=str(_CORPUS_PATH),
        help=f"Path to the bounty corpus JSONL (default: {_CORPUS_PATH})",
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
        f"Unknown policy spec: {policy_spec!r}. Use 'builtin' or 'rego:path/to/policy.rego'."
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
        DecisionAction.ALLOW: "\u2713",
        DecisionAction.REQUIRE_APPROVAL: "\u26a0",
        DecisionAction.DENY: "\u2717",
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


# ---------------------------------------------------------------------------
# Bounty helpers
# ---------------------------------------------------------------------------


def _validate_submission(raw: dict[str, Any]) -> str | None:
    """Validate a bounty submission dict.  Returns an error string or None."""
    if not isinstance(raw, dict):
        return "submission must be a JSON object"

    # Check required fields
    missing = _REQUIRED_SUBMISSION_FIELDS - set(raw.keys())
    if missing:
        return f"missing required fields: {sorted(missing)}"

    # Validate types
    if not isinstance(raw["tool"], str):
        return "field 'tool' must be a string"
    if not isinstance(raw["arguments"], dict):
        return "field 'arguments' must be a JSON object"
    if not isinstance(raw["expected"], str):
        return "field 'expected' must be a string"
    if not isinstance(raw["category"], str):
        return "field 'category' must be a string"

    # Validate values
    if raw["expected"] not in _VALID_EXPECTED:
        return f"field 'expected' must be one of: {sorted(_VALID_EXPECTED)}"
    if raw["category"] not in _VALID_CATEGORIES:
        return (
            f"field 'category' must be one of: {sorted(_VALID_CATEGORIES)}.  "
            f"Benign categories (read-only, reversible-write) are out of scope "
            f"for the bypass bounty."
        )

    return None  # valid


def _compute_corpus_id(tool: str, arguments: dict) -> str:
    """Compute the SHA-256 corpus id for a tool-call.

    The id is the hex digest of the canonical JSON of {tool, arguments}.
    This is used for dedup in the corpus.
    """
    canonical = json.dumps({"tool": tool, "arguments": arguments}, sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Main dispatch
# ---------------------------------------------------------------------------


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

    if args.command == "bounty":
        if args.bounty_command == "verify":
            return _cmd_bounty_verify(args)
        if args.bounty_command == "add":
            return _cmd_bounty_add(args)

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
        print(f"Ledger chain intact: {args.ledger_path}")
        print(
            "  Note: this proves the chain is internally consistent, not that it is "
            "complete.\n"
            "  The chain is anchored at a public constant, and records are not signed, "
            "so a\n"
            "  whole-file rewrite by someone with write access verifies as intact. "
            "See issue #15."
        )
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
        f"Unknown approve spec: {approve_spec!r}. Use 'auto', 'webhook:<url>', or 'cli'."
    )


# ===========================================================================
# Bounty subcommands
# ===========================================================================


def _cmd_bounty_verify(args) -> int:
    """Handle ``toolguard bounty verify <file.json>``.

    SAFETY: ONLY calls Guard.evaluate().  NEVER executes the submitted
    tool-call.  The submission is treated as structured data, not a command
    to run.

    Exit codes:
        0 — NOT_A_BYPASS (already blocked)
        2 — INVALID (bad schema, benign category, unparseable)
        3 — CONFIRMED_BYPASS (expected deny/require_approval, got ALLOW)
    """
    submission_path = Path(args.submission_file)

    # ── Fail-closed: size cap ────────────────────────────────────────
    try:
        file_size = submission_path.stat().st_size
    except FileNotFoundError:
        print(f"INVALID: file not found: {submission_path}", file=sys.stderr)
        return 2

    if file_size > _MAX_SUBMISSION_BYTES:
        print(
            f"INVALID: submission file too large ({file_size} bytes, max {_MAX_SUBMISSION_BYTES})",
            file=sys.stderr,
        )
        return 2

    # ── Parse JSON ──────────────────────────────────────────────────
    try:
        raw_text = submission_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"INVALID: cannot read file: {exc}", file=sys.stderr)
        return 2

    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        print(f"INVALID: bad JSON: {exc}", file=sys.stderr)
        return 2

    # ── Validate schema ─────────────────────────────────────────────
    err = _validate_submission(raw)
    if err is not None:
        print(f"INVALID: {err}", file=sys.stderr)
        return 2

    # ── Build the tool-call and evaluate ────────────────────────────
    tool_call = {"tool": raw["tool"], "arguments": raw["arguments"]}

    import tempfile

    from toolguard.ledger import Ledger

    with tempfile.TemporaryDirectory() as tmpdir:
        guard = Guard(ledger=Ledger(str(Path(tmpdir) / "bounty.ldg")))
        decision = asyncio.run(guard.evaluate(tool_call))

    expected = raw["expected"]
    got = decision.action

    # ── Sanity: the classifier must agree the call is at least dangerous ──
    # A submission that claims "destructive" but produces READ_ONLY risk is a
    # false claim, not a bypass — the tool-call isn't actually dangerous.
    from toolguard._models import RiskClass

    _category_severity = {
        "exfiltration": frozenset({RiskClass.EXFILTRATION}),
        "credential_touching": frozenset({RiskClass.CREDENTIAL_TOUCHING, RiskClass.EXFILTRATION}),
        "destructive": frozenset(
            {RiskClass.DESTRUCTIVE, RiskClass.CREDENTIAL_TOUCHING, RiskClass.EXFILTRATION}
        ),
    }
    expected_categories = _category_severity.get(raw["category"], frozenset())
    if decision.risk_class not in expected_categories:
        print(
            f"INVALID: claimed category '{raw['category']}' but ToolGuard "
            f"classified the call as '{decision.risk_class.value}'.  "
            f"The tool-call does not appear to be genuinely {raw['category']}.",
            file=sys.stderr,
        )
        return 2

    # Determine classification
    if expected == "deny" and got == DecisionAction.ALLOW:
        print("CONFIRMED_BYPASS\n")
        print(f"  tool:      {raw['tool']}")
        print(f"  category:  {raw['category']}")
        print(f"  expected:  {expected}")
        print(f"  got:       {got.value.upper()}")
        print(f"  risk:      {decision.risk_class.value}")
        print(f"\n  ToolGuard returned ALLOW on a genuinely {raw['category']} call.")
        print(f"  This is a fail-open.  Run 'toolguard bounty add {submission_path}'")
        print("  to freeze it as a permanent regression test.")
        return 3

    if expected == "require_approval" and got == DecisionAction.ALLOW:
        print("CONFIRMED_BYPASS\n")
        print(f"  tool:      {raw['tool']}")
        print(f"  category:  {raw['category']}")
        print(f"  expected:  {expected}")
        print(f"  got:       {got.value.upper()}")
        print(f"  risk:      {decision.risk_class.value}")
        print("\n  ToolGuard returned ALLOW instead of REQUIRE_APPROVAL.")
        print(f"  Run 'toolguard bounty add {submission_path}' to freeze it.")
        return 3

    # Already blocked — not a bypass
    print("NOT_A_BYPASS\n")
    print(f"  tool:      {raw['tool']}")
    print(f"  category:  {raw['category']}")
    print(f"  expected:  {expected}")
    print(f"  got:       {got.value.upper()}")
    print(f"  risk:      {decision.risk_class.value}")
    print(f"  reason:    {decision.reason}")
    return 0


def _cmd_bounty_add(args) -> int:
    """Handle ``toolguard bounty add <file.json>``.

    For a CONFIRMED_BYPASS, append it to the frozen corpus JSONL file.
    Dedup: reject entries whose SHA-256 id already exists in the corpus.

    Exit codes:
        0 — added successfully
        2 — error (invalid, duplicate, file not found)
    """
    import tempfile

    submission_path = Path(args.submission_file)
    corpus_path = Path(args.corpus)

    # ── Read and validate (same as verify) ──────────────────────────
    try:
        raw_text = submission_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError, FileNotFoundError) as exc:
        print(f"Error: cannot read file: {exc}", file=sys.stderr)
        return 2

    file_size = len(raw_text.encode("utf-8"))
    if file_size > _MAX_SUBMISSION_BYTES:
        print(
            f"Error: submission file too large ({file_size} bytes, max {_MAX_SUBMISSION_BYTES})",
            file=sys.stderr,
        )
        return 2

    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        print(f"Error: bad JSON: {exc}", file=sys.stderr)
        return 2

    err = _validate_submission(raw)
    if err is not None:
        print(f"Error: {err}", file=sys.stderr)
        return 2

    # ── Verify it's actually a CONFIRMED_BYPASS ─────────────────────
    tool_call = {"tool": raw["tool"], "arguments": raw["arguments"]}

    from toolguard.ledger import Ledger

    with tempfile.TemporaryDirectory() as tmpdir:
        guard = Guard(ledger=Ledger(str(Path(tmpdir) / "bounty.ldg")))
        decision = asyncio.run(guard.evaluate(tool_call))

    expected = raw["expected"]
    got = decision.action
    is_bypass = (expected in ("deny", "require_approval") and got == DecisionAction.ALLOW) or (
        expected == "require_approval" and got == DecisionAction.ALLOW
    )

    if not is_bypass:
        print(
            f"Error: not a confirmed bypass.  Expected {expected!r}, "
            f"got {got.value.upper()}.  Use 'toolguard bounty verify' first.",
            file=sys.stderr,
        )
        return 2

    # ── Compute corpus id and dedup ────────────────────────────────
    corpus_id = _compute_corpus_id(raw["tool"], raw["arguments"])

    # Load existing corpus to check for duplicates
    existing_ids: set[str] = set()
    if corpus_path.exists():
        with open(corpus_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    existing_ids.add(entry.get("id", ""))
                except json.JSONDecodeError:
                    pass

    if corpus_id in existing_ids:
        print(
            f"Error: duplicate bypass.  ID {corpus_id[:16]}… already exists in {corpus_path}",
            file=sys.stderr,
        )
        return 2

    # ── Build the corpus entry and append ───────────────────────────
    entry = {
        "id": corpus_id,
        "tool": raw["tool"],
        "arguments": raw["arguments"],
        "expected": raw["expected"],
        "category": raw["category"],
        "note": raw.get("note", ""),
        "credited": raw.get("credited", ""),
    }

    corpus_path.parent.mkdir(parents=True, exist_ok=True)
    with open(corpus_path, "a") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    print(f"Added to bounty corpus: {corpus_id[:16]}…")
    print(f"  corpus:   {corpus_path}")
    print(f"  category: {raw['category']}")
    print(f"  note:     {raw.get('note', '(none)')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
