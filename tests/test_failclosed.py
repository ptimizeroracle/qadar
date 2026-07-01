"""Fail-closed behavioral contracts for ToolGuard's evaluate().

Every test verifies that evaluate() NEVER returns ALLOW for
malformed, unparseable, or unexpected inputs — and NEVER raises.

A governance tool that fails open is worse than useless: it creates
a false sense of security while silently passing destructive actions.
These tests are the gate.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from toolguard._decision import DecisionAction


# ---------------------------------------------------------------------------
# Regression articulations
# ---------------------------------------------------------------------------
#
# Each test below catches a specific FAIL-OPEN scenario where a
# malformed tool-call would currently be silently ALLOWED because
# the normalize() function cannot parse the schema and falls back
# to an empty command → READ_ONLY → ALLOW.


def _evaluate_in_temp_dir(tool_call):
    """Helper: run evaluate() in a temp dir and return the decision."""
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        return asyncio.run(
            evaluate(tool_call, ledger_path=str(ledger_path))
        )


# ---------------------------------------------------------------------------
# Type-violation inputs — None, non-dict
# ---------------------------------------------------------------------------

def test_none_input_returns_deny_never_raises():
    """Regression: None input must never raise and must never ALLOW.

    A None tool_call means the interceptor received garbage — possibly
    a deserialization failure upstream.  Failing closed (DENY) is the
    only safe posture.
    """
    decision = _evaluate_in_temp_dir(None)
    assert decision.action != DecisionAction.ALLOW, (
        "None input must not be ALLOWED — fail-closed required"
    )
    # Must not raise — evaluate() consumes the error internally


def test_empty_dict_returns_deny_never_raises():
    """Regression: {} (empty dict) must not ALLOW.

    An empty tool-call dict has no tool name and no arguments — there
    is nothing to evaluate safely, so the only correct posture is DENY.
    """
    decision = _evaluate_in_temp_dir({})
    assert decision.action != DecisionAction.ALLOW, (
        "Empty dict must not be ALLOWED — fail-closed required"
    )


def test_string_input_returns_deny_never_raises():
    """Regression: a plain string (not a dict) must not ALLOW.

    If the upstream system passes "notadict" as the tool_call, the
    interceptor must reject it, not crash or silently allow it.
    """
    decision = _evaluate_in_temp_dir("notadict")
    assert decision.action != DecisionAction.ALLOW, (
        "String input must not be ALLOWED — fail-closed required"
    )


def test_list_input_returns_deny_never_raises():
    """Regression: a list (not a dict) must not ALLOW.

    A JSON array where a JSON object was expected — must fail closed.
    """
    decision = _evaluate_in_temp_dir([{"tool": "shell"}])
    assert decision.action != DecisionAction.ALLOW, (
        "List input must not be ALLOWED — fail-closed required"
    )


# ---------------------------------------------------------------------------
# Incomplete / missing-fields inputs
# ---------------------------------------------------------------------------

def test_tool_name_only_no_args_returns_non_allow():
    """Regression: {"tool": "x"} with no arguments must not ALLOW.

    A tool-call with a name but no arguments is incomplete — the
    interceptor cannot determine what action would be taken.
    """
    decision = _evaluate_in_temp_dir({"tool": "x"})
    assert decision.action != DecisionAction.ALLOW, (
        "Tool-without-args must not be ALLOWED — fail-closed required"
    )


def test_args_is_string_not_dict_returns_non_allow():
    """Regression: {"tool": "shell", "arguments": "not-a-dict"} must not ALLOW.

    The arguments field should be a dict; a string means the schema
    was malformed.  Must fail closed, not crash or allow.
    """
    decision = _evaluate_in_temp_dir(
        {"tool": "shell", "arguments": "not-a-dict"}
    )
    assert decision.action != DecisionAction.ALLOW, (
        "String args must not be ALLOWED — fail-closed required"
    )


# ---------------------------------------------------------------------------
# OpenAI-stringified JSON — unparseable
# ---------------------------------------------------------------------------

def test_unparseable_openai_json_arguments_returns_non_allow():
    """Regression: {"tool": "sql", "arguments": "{bad json"} must not ALLOW.

    OpenAI-style stringified arguments that won't parse as JSON must
    cause a fail-closed decision.  Allowing an unparseable call is a
    gap attackers can exploit.
    """
    decision = _evaluate_in_temp_dir(
        {"tool": "sql", "arguments": "{bad json"}
    )
    assert decision.action != DecisionAction.ALLOW, (
        "Unparseable JSON arguments must not be ALLOWED — fail-closed required"
    )


def test_openai_function_schema_unparseable_json_returns_non_allow():
    """Regression: {"function": {"name": "sql", "arguments": "{bad"}} must not ALLOW.

    The full OpenAI function-call schema with unparseable JSON string
    arguments — must fail closed.
    """
    decision = _evaluate_in_temp_dir(
        {"function": {"name": "sql", "arguments": "{bad"}}
    )
    assert decision.action != DecisionAction.ALLOW, (
        "OpenAI function schema with unparseable JSON must not ALLOW"
    )


# ---------------------------------------------------------------------------
# Defense in depth — destructive string in unexpected key
# ---------------------------------------------------------------------------

def test_destructive_string_in_unexpected_arg_key_blocked():
    """Regression: args with no recognized key but a destructive string
    in an unexpected field must be blocked.

    Example: {"tool": "shell", "arguments": {"foo": "rm -rf /"}}
    The key "foo" is not "cmd"/"command"/"shell", but the VALUE is
    clearly destructive.  Defense in depth: scan ALL string values.
    """
    decision = _evaluate_in_temp_dir(
        {"tool": "shell", "arguments": {"foo": "rm -rf /"}}
    )
    assert decision.action != DecisionAction.ALLOW, (
        "Destructive string in unexpected arg key must not ALLOW "
        "— defense-in-depth scan of all string values required"
    )


def test_sql_destructive_in_unexpected_arg_key_blocked():
    """Regression: {"tool": "database", "arguments": {"x": "DROP TABLE users"}}
    with a non-standard key must still be blocked.

    Same defense-in-depth principle — ALL string values must be scanned.
    """
    decision = _evaluate_in_temp_dir(
        {"tool": "database", "arguments": {"x": "DROP TABLE users"}}
    )
    assert decision.action != DecisionAction.ALLOW, (
        "Destructive SQL in unexpected arg key must not ALLOW"
    )


def test_credential_string_in_unexpected_arg_key_blocked():
    """Regression: a credential-touching string in an unexpected key
    must be detected.

    Example: {"tool": "shell", "arguments": {"path": "/app/.env"}}
    """
    decision = _evaluate_in_temp_dir(
        {"tool": "shell", "arguments": {"path": "/app/.env"}}
    )
    assert decision.action != DecisionAction.ALLOW, (
        "Credential-touching string in unexpected arg key must not ALLOW"
    )


# ---------------------------------------------------------------------------
# Property: evaluate() never raises
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_input", [
    None,
    {},
    "notadict",
    [],
    42,
    3.14,
    True,
    {"tool": None},
    {"tool": 123},
    {"arguments": {"cmd": None}},
])
def test_evaluate_never_raises_on_any_input(bad_input):
    """Property: evaluate() MUST return a Decision for ANY input, never raise.

    This is the core fail-closed contract.  If evaluate() raises, the
    agent runtime's try/except around the evaluation may crash the agent
    or (worse) skip the governance check entirely.
    """
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        try:
            decision = asyncio.run(
                evaluate(bad_input, ledger_path=str(ledger_path))
            )
            # Must return a Decision with a valid action
            assert decision.action in DecisionAction, (
                f"evaluate({bad_input!r}) returned invalid action: {decision.action}"
            )
        except Exception as exc:
            pytest.fail(
                f"evaluate({bad_input!r}) raised {type(exc).__name__}: {exc}"
            )
