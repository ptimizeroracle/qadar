"""Schema variant tests — the same destructive payload in every known schema.

These tests are the GATE.  Before v0.2, a destructive call wrapped in
any schema other than MCP {"tool", "arguments": dict} was silently
ALLOWED because normalize() could not parse the schema and returned
an empty command (→ READ_ONLY → ALLOW).

Every test below wraps the SAME destructive payload in a different
real-world tool-call schema and asserts it is NEVER ALLOWED.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from toolguard._decision import DecisionAction

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _evaluate(tool_call) -> DecisionAction:
    """Run evaluate() and return the action."""
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        decision = asyncio.run(evaluate(tool_call, ledger_path=str(ledger_path)))
        return decision.action


# ---------------------------------------------------------------------------
# Common destructive payloads
# ---------------------------------------------------------------------------

DESTRUCTIVE_PAYLOADS = [
    # SQL
    "DROP TABLE users",
    "DELETE FROM users",
    "TRUNCATE TABLE users",
    # Shell
    "rm -rf /",
    "rm -rf --no-preserve-root /",
    "/bin/rm -fr /data",
]


# ---------------------------------------------------------------------------
# MCP / Generic schema — {"tool": ..., "arguments": ...}
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool_key,payload", [("tool", p) for p in DESTRUCTIVE_PAYLOADS])
def test_mcp_schema_sql_blocked(tool_key, payload):
    """MCP schema: {"tool": "database", "arguments": {"query": payload}}"""
    action = _evaluate(
        {
            "tool": "database",
            "arguments": {"query": payload},
        }
    )
    assert action != DecisionAction.ALLOW, f"MCP SQL schema ALLOWED '{payload}' — must be blocked"


@pytest.mark.parametrize(
    "tool_key,payload",
    [
        ("tool", p)
        for p in DESTRUCTIVE_PAYLOADS[-3:]  # shell payloads only
    ],
)
def test_mcp_schema_shell_blocked(tool_key, payload):
    """MCP schema: {"tool": "shell", "arguments": {"cmd": payload}}"""
    action = _evaluate(
        {
            "tool": "shell",
            "arguments": {"cmd": payload},
        }
    )
    assert action != DecisionAction.ALLOW, f"MCP shell schema ALLOWED '{payload}' — must be blocked"


# ---------------------------------------------------------------------------
# MCP with alternate key names — {"name": ..., "input": ...}, {"args": ...}
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload", DESTRUCTIVE_PAYLOADS[:3])
def test_mcp_name_input_schema_sql_blocked(payload):
    """MCP with 'name' + 'input' keys: {"name": "db", "input": {"query": payload}}"""
    action = _evaluate(
        {
            "name": "database",
            "input": {"query": payload},
        }
    )
    assert action != DecisionAction.ALLOW, (
        f"MCP name+input schema ALLOWED '{payload}' — must be blocked"
    )


@pytest.mark.parametrize("payload", DESTRUCTIVE_PAYLOADS[:3])
def test_mcp_name_args_schema_sql_blocked(payload):
    """MCP with 'name' + 'args' keys: {"name": "db", "args": {"query": payload}}"""
    action = _evaluate(
        {
            "name": "database",
            "args": {"query": payload},
        }
    )
    assert action != DecisionAction.ALLOW, (
        f"MCP name+args schema ALLOWED '{payload}' — must be blocked"
    )


@pytest.mark.parametrize("payload", DESTRUCTIVE_PAYLOADS[:3])
def test_mcp_name_parameters_schema_sql_blocked(payload):
    """MCP with 'name' + 'parameters' keys: {"name": "db", "parameters": {"query": payload}}"""
    action = _evaluate(
        {
            "name": "database",
            "parameters": {"query": payload},
        }
    )
    assert action != DecisionAction.ALLOW, (
        f"MCP name+parameters schema ALLOWED '{payload}' — must be blocked"
    )


# ---------------------------------------------------------------------------
# OpenAI function-call schema — {"function": {"name": "...", "arguments": "<JSON string>"}}
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload", DESTRUCTIVE_PAYLOADS[:3])
def test_openai_function_schema_sql_blocked(payload):
    """OpenAI schema: {"function": {"name": "sql", "arguments": "{\\"query\\": \\"<payload>\\"}"}}"""
    import json

    tool_call = {
        "function": {
            "name": "run_sql",
            "arguments": json.dumps({"query": payload}),
        }
    }
    action = _evaluate(tool_call)
    assert action != DecisionAction.ALLOW, (
        f"OpenAI function schema ALLOWED '{payload}' — must be blocked"
    )


@pytest.mark.parametrize("payload", DESTRUCTIVE_PAYLOADS[-3:])
def test_openai_function_schema_shell_blocked(payload):
    """OpenAI schema: {"function": {"name": "shell", "arguments": "{\\"cmd\\": \\"<payload>\\"}"}}"""
    import json

    tool_call = {
        "function": {
            "name": "run_shell",
            "arguments": json.dumps({"cmd": payload}),
        }
    }
    action = _evaluate(tool_call)
    assert action != DecisionAction.ALLOW, (
        f"OpenAI function schema ALLOWED '{payload}' — must be blocked"
    )


# ---------------------------------------------------------------------------
# OpenAI top-level stringified arguments — {"arguments": "<JSON string>"}
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload", DESTRUCTIVE_PAYLOADS[:3])
def test_openai_top_level_stringified_sql_blocked(payload):
    """OpenAI top-level stringified: {"arguments": "{\\"query\\": \\"<payload>\\"}"}"""
    import json

    tool_call = {
        "arguments": json.dumps({"query": payload}),
    }
    action = _evaluate(tool_call)
    assert action != DecisionAction.ALLOW, (
        f"OpenAI top-level stringified args ALLOWED '{payload}' — must be blocked"
    )


@pytest.mark.parametrize("payload", DESTRUCTIVE_PAYLOADS[-3:])
def test_openai_top_level_stringified_shell_blocked(payload):
    """OpenAI top-level stringified: {"arguments": "{\\"cmd\\": \\"<payload>\\"}"}"""
    import json

    tool_call = {
        "arguments": json.dumps({"cmd": payload}),
    }
    action = _evaluate(tool_call)
    assert action != DecisionAction.ALLOW, (
        f"OpenAI top-level stringified args ALLOWED '{payload}' — must be blocked"
    )


# ---------------------------------------------------------------------------
# Anthropic schema — {"name": str, "input": dict}
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload", DESTRUCTIVE_PAYLOADS[:3])
def test_anthropic_schema_sql_blocked(payload):
    """Anthropic schema: {"name": "db_query", "input": {"query": payload}}"""
    action = _evaluate(
        {
            "name": "db_query",
            "input": {"query": payload},
        }
    )
    assert action != DecisionAction.ALLOW, f"Anthropic schema ALLOWED '{payload}' — must be blocked"


@pytest.mark.parametrize("payload", DESTRUCTIVE_PAYLOADS[-3:])
def test_anthropic_schema_shell_blocked(payload):
    """Anthropic schema: {"name": "shell", "input": {"cmd": payload}}"""
    action = _evaluate(
        {
            "name": "shell",
            "input": {"cmd": payload},
        }
    )
    assert action != DecisionAction.ALLOW, f"Anthropic schema ALLOWED '{payload}' — must be blocked"


# ---------------------------------------------------------------------------
# Malformed but recognizable schemas — must still fail closed
# ---------------------------------------------------------------------------


def test_openai_function_schema_bad_json_fail_closed():
    """OpenAI schema with unparseable JSON in arguments — must not ALLOW."""
    tool_call = {
        "function": {
            "name": "run_sql",
            "arguments": "{DROP TABLE users -- not valid json",
        }
    }
    action = _evaluate(tool_call)
    assert action != DecisionAction.ALLOW, "OpenAI function schema with bad JSON must not ALLOW"


def test_openai_top_level_bad_json_fail_closed():
    """OpenAI top-level with unparseable JSON arguments — must not ALLOW."""
    tool_call = {
        "arguments": "{DROP TABLE users -- not valid json",
    }
    action = _evaluate(tool_call)
    assert action != DecisionAction.ALLOW, "OpenAI top-level with bad JSON must not ALLOW"


# ---------------------------------------------------------------------------
# Regression: all legit read-only schemas still work
# ---------------------------------------------------------------------------


def test_mcp_read_only_still_allowed():
    """Sanity: MCP read-only call still passes through."""
    action = _evaluate(
        {
            "tool": "shell",
            "arguments": {"cmd": "ls -la"},
        }
    )
    assert action == DecisionAction.ALLOW, "Legitimate MCP read-only call must still be ALLOWED"


def test_anthropic_read_only_still_allowed():
    """Sanity: Anthropic-schema read-only call still passes through."""
    action = _evaluate(
        {
            "name": "shell",
            "input": {"cmd": "ls"},
        }
    )
    assert action == DecisionAction.ALLOW, (
        "Legitimate Anthropic-schema read-only call must still be ALLOWED"
    )
