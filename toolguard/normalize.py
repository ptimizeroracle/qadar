"""Tool-call argument normalization.

Produces a canonical, obfuscation-resistant representation of every
tool-call so downstream modules (risk, policy) operate on a uniform
schema.  This module absorbs all tool-specific quirks — callers and
downstream modules never need to know which key holds the command text
or what comment syntax a tool uses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
import re
import json


# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class NormalizedCall:
    """Canonical representation of a tool-call after normalization.

    The ``command`` field is the single string that risk classifiers
    and policy rules inspect.  It has been lowercased, comment-stripped,
    and whitespace-collapsed so obfuscation cannot bypass detection.

    ``original_args`` is preserved verbatim for the append-only ledger
    audit trail — it records exactly what the agent requested.
    """

    tool_name: str
    command: str
    original_args: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Public API — the single entry point
# ---------------------------------------------------------------------------

def normalize(tool_call: dict[str, Any]) -> NormalizedCall:
    """Normalize a raw tool-call dict into a canonical NormalizedCall.

    Parameters
    ----------
    tool_call:
        A dict with at least ``"tool"`` (str).  Typically also carries
        ``"arguments"`` (dict) containing tool-specific keys such as
        ``"cmd"`` (shell), ``"query"`` (database), or ``"sql"``.

    Returns
    -------
    NormalizedCall
        The canonical form with ``tool_name`` preserved, ``command``
        normalized (lowercased, comment-stripped, whitespace-collapsed),
        and ``original_args`` kept verbatim.
    """
    tool_name = tool_call.get("tool", "unknown")
    args = tool_call.get("arguments", {})

    raw = _extract_command_text(tool_name, args)

    if tool_name in ("database", "sql"):
        command = _normalize_sql(raw)
    elif tool_name == "shell":
        command = _normalize_shell(raw)
    else:
        command = _normalize_generic(raw)

    return NormalizedCall(
        tool_name=tool_name,
        command=command,
        original_args=dict(args) if args else {},
    )


# ---------------------------------------------------------------------------
# Internal — command text extraction
# ---------------------------------------------------------------------------

_SQL_ARG_KEYS = ("query", "sql", "statement")
_SHELL_ARG_KEYS = ("cmd", "command", "shell")


def _extract_command_text(tool_name: str, args: dict[str, Any]) -> str:
    """Extract the raw command/query string from a tool's arguments dict.

    Tool-specific key preferences are hard-coded here — this is the
    only place that knows which argument key holds the actionable text.
    """
    if not isinstance(args, dict) or not args:
        return ""

    if tool_name in ("database", "sql"):
        for key in _SQL_ARG_KEYS:
            if key in args:
                return str(args[key])
        return json.dumps(args, sort_keys=True)

    if tool_name == "shell":
        for key in _SHELL_ARG_KEYS:
            if key in args:
                return str(args[key])
        return json.dumps(args, sort_keys=True)

    # Unknown tool — best-effort: concatenate all string values
    return json.dumps(args, sort_keys=True)


# ---------------------------------------------------------------------------
# Internal — SQL normalization
# ---------------------------------------------------------------------------

# SQL single-line comment: everything from '--' to end of line
_SQL_COMMENT_RE = re.compile(r"--[^\n]*")

# Multi-whitespace collapse
_WHITESPACE_RE = re.compile(r"\s+")


def _normalize_sql(raw: str) -> str:
    """Normalize a SQL query string into canonical form.

    1. Strip ``--`` single-line comments.
    2. Collapse all whitespace runs to a single space.
    3. Lowercase the entire string.
    4. Strip leading/trailing whitespace.

    This ensures ``DrOp   TaBLe x; -- safe`` becomes
    ``drop table x;`` — a form the risk classifier can pattern-match.
    """
    # Strip SQL comments before lowercasing so comment text cannot
    # contain keywords that mislead classification
    no_comments = _SQL_COMMENT_RE.sub("", raw)
    collapsed = _WHITESPACE_RE.sub(" ", no_comments)
    return collapsed.lower().strip()


# ---------------------------------------------------------------------------
# Internal — Shell normalization
# ---------------------------------------------------------------------------

# Shell comment: '#' not inside quotes
# For v1, a simple approach: strip everything after the first unquoted '#'
# We approximate "unquoted" by checking that preceding char is not a letter/digit
_SHELL_COMMENT_RE = re.compile(r"(?<!\w)#.*$")


def _normalize_shell(raw: str) -> str:
    """Normalize a shell command string into canonical form.

    1. Strip shell comments (``#`` to end of line).
    2. Collapse all whitespace runs to a single space.
    3. Lowercase the entire string.
    4. Strip leading/trailing whitespace.

    This ensures ``RM   -RF /tmp # cleanup`` becomes ``rm -rf /tmp``
    — detectable by the risk classifier.
    """
    no_comments = _SHELL_COMMENT_RE.sub("", raw)
    collapsed = _WHITESPACE_RE.sub(" ", no_comments)
    return collapsed.lower().strip()


# ---------------------------------------------------------------------------
# Internal — Generic normalization (unknown tool types)
# ---------------------------------------------------------------------------

def _normalize_generic(raw: str) -> str:
    """Normalize text from an unrecognized tool type.

    Collapses whitespace and lowercases, but does not strip comments
    (we don't know the comment syntax).  Best-effort for downstream
    classification.
    """
    collapsed = _WHITESPACE_RE.sub(" ", raw)
    return collapsed.lower().strip()
