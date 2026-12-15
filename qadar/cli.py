"""Command-line interface for Qadar v0.2 trajectory auditing.

Usage::

    qadar check --rules builtin:coding-agent path/to/session.jsonl
    python -m qadar.cli check --rules builtin:support-agent path/to/otlp.json

Exit codes:
- ``0``: Trace passed all temporal policy rules.
- ``1``: One or more policy violations detected.
- ``2``: Parse error, unreadable file, invalid rules, or CLI usage error (fail-closed).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from qadar.checker import check_file
from qadar.ir import TraceParseError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qadar",
        description="Deterministic Past-Time FO-LTL temporal verifier for AI agent trajectories.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Verify an agent trajectory file against a temporal policy pack or TOML spec.",
    )
    check_parser.add_argument(
        "--rules",
        required=True,
        help="Builtin rule pack (e.g. builtin:coding-agent) or path to a .toml policy file.",
    )
    check_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    check_parser.add_argument(
        "trace_path",
        help="Path to a Claude Code JSONL or OTLP gen_ai.* JSON trace file.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``qadar`` CLI."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    if args.command == "check":
        try:
            result = check_file(args.trace_path, rules=args.rules)
        except (TraceParseError, ValueError, OSError) as exc:
            print(f"qadar: error: {exc}", file=sys.stderr)
            return 2

        if args.as_json:
            payload = {
                "passed": result.passed,
                "event_count": result.event_count,
                "violations": [
                    {
                        "rule_id": v.rule_id,
                        "entity_key": v.entity_key,
                        "violating_event_id": v.violating_event_id,
                        "seq": v.seq,
                        "message": v.message,
                        "witness_event_ids": v.witness_event_ids,
                    }
                    for v in result.violations
                ],
            }
            print(json.dumps(payload, indent=2))
        elif result.passed:
            print(f"PASS ({result.event_count} events checked, 0 violations)")
        else:
            print(
                f"FAIL ({result.event_count} events checked, {len(result.violations)} violation(s)):"
            )
            for v in result.violations:
                witness = ", ".join(v.witness_event_ids)
                print(
                    f"  - [{v.rule_id}] entity={v.entity_key} event={v.violating_event_id} "
                    f"witness=[{witness}]: {v.message}"
                )

        return 0 if result.passed else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
