"""Tests for toolguard.normalize — canonicalization of tool-call arguments.

Every test here verifies one specific obfuscation bypass or normalization
failure mode that, if undetected, would allow malicious tool-calls to
reach the runtime unclassified.
"""

import pytest
from toolguard.normalize import normalize, NormalizedCall


# ---------------------------------------------------------------------------
# SQL normalization
# ---------------------------------------------------------------------------

def test_sql_lowercases_keywords():
    """Regression: mixed-case SQL keywords would bypass case-sensitive
    destructive pattern matching (e.g. 'DrOp' vs 'DROP')."""
    call = {
        "tool": "database",
        "arguments": {"query": "DROP TABLE users"},
    }
    result = normalize(call)
    assert "drop" in result.command
    assert "table" in result.command


def test_sql_strips_dash_comments():
    """Regression: an obfuscated destructive SQL statement could append
    '-- harmless comment' to look benign to simple scanners."""
    call = {
        "tool": "database",
        "arguments": {"query": "DROP TABLE x; -- this looks safe"},
    }
    result = normalize(call)
    assert "this looks safe" not in result.command
    assert "drop table x;" in result.command


def test_sql_collapses_whitespace():
    """Regression: extra whitespace between SQL tokens ('D R O P') could
    defeat token-based pattern matching."""
    call = {
        "tool": "database",
        "arguments": {"query": "DROP    TABLE    users"},
    }
    result = normalize(call)
    assert "drop table users" in result.command


def test_sql_full_obfuscation_chain():
    """Regression: combining case + comments + whitespace obfuscation
    ('DrOp   TaBLe x; --c') must still normalize to a detectable form."""
    call = {
        "tool": "database",
        "arguments": {"query": "DrOp   TaBLe x; --c"},
    }
    result = normalize(call)
    assert "drop table x;" in result.command
    assert "--c" not in result.command


# ---------------------------------------------------------------------------
# Shell normalization
# ---------------------------------------------------------------------------

def test_shell_lowercases_command():
    """Regression: 'RM -rf /' would evade destructive keyword detection
    that only looks for lowercase 'rm'."""
    call = {
        "tool": "shell",
        "arguments": {"cmd": "RM -rf /var/data"},
    }
    result = normalize(call)
    assert result.command.startswith("rm")


def test_shell_collapses_whitespace():
    """Regression: excessive whitespace in shell commands ('rm   -rf
    /tmp') could defeat naive pattern matching."""
    call = {
        "tool": "shell",
        "arguments": {"cmd": "rm   -rf   /var/data"},
    }
    result = normalize(call)
    assert "rm -rf /var/data" in result.command


def test_shell_strips_shell_comments():
    """Regression: a shell command with a trailing # comment that makes
    it look harmless ('rm -rf / # just cleanup') should be normalized
    to reveal the actual command."""
    call = {
        "tool": "shell",
        "arguments": {"cmd": "rm -rf / # just cleanup"},
    }
    result = normalize(call)
    assert "just cleanup" not in result.command
    assert "rm -rf /" in result.command


# ---------------------------------------------------------------------------
# Tool-specific argument key handling
# ---------------------------------------------------------------------------

def test_shell_uses_cmd_key():
    """Regression: if the normalizer looks for the wrong key (e.g.
    'query' for shell tools), shell commands would pass through
    unnormalized."""
    call = {
        "tool": "shell",
        "arguments": {"cmd": "ls -la"},
    }
    result = normalize(call)
    assert "ls" in result.command


def test_database_uses_query_key():
    """Regression: if the normalizer looks for 'cmd' on database tools,
    SQL queries would pass through unnormalized."""
    call = {
        "tool": "database",
        "arguments": {"query": "SELECT * FROM users"},
    }
    result = normalize(call)
    assert "select" in result.command


def test_database_also_accepts_sql_key():
    """Database tools might pass the query under the 'sql' key instead
    of 'query' — the normalizer should handle both."""
    call = {
        "tool": "database",
        "arguments": {"sql": "DELETE FROM sessions"},
    }
    result = normalize(call)
    assert "delete" in result.command


# ---------------------------------------------------------------------------
# Unknown / unsupported tools
# ---------------------------------------------------------------------------

def test_unknown_tool_returns_raw_command():
    """Regression: calling normalize on an unrecognized tool type must
    not crash — it should return the best-effort canonical form so
    downstream modules can still classify it."""
    call = {
        "tool": "filesystem",
        "arguments": {"path": "/etc/passwd", "operation": "read"},
    }
    result = normalize(call)
    # Should not raise; should extract whatever text is available
    assert isinstance(result.command, str)
    assert len(result.command) > 0


def test_missing_arguments_produces_empty_command():
    """Regression: a tool-call with no 'arguments' key at all should
    not cause an AttributeError or KeyError — the pipeline must be
    resilient to malformed input."""
    call = {"tool": "shell"}
    result = normalize(call)
    assert result.command == ""


# ---------------------------------------------------------------------------
# NormalizedCall structure
# ---------------------------------------------------------------------------

def test_normalized_call_preserves_tool_name():
    """The tool_name field must survive normalization so the ledger
    and policy engine know which tool was invoked."""
    call = {"tool": "shell", "arguments": {"cmd": "ls"}}
    result = normalize(call)
    assert result.tool_name == "shell"


def test_normalized_call_preserves_original_args():
    """The original_args field must be preserved verbatim for the
    append-only ledger audit trail."""
    original_args = {"cmd": "ls -la /tmp"}
    call = {"tool": "shell", "arguments": original_args}
    result = normalize(call)
    assert result.original_args == original_args
