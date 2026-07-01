"""Tool-call argument normalization with multi-schema support.

Produces a canonical, obfuscation-resistant representation of every
tool-call so downstream modules (risk, policy) operate on a uniform
schema.  This module absorbs all tool-specific quirks — callers and
downstream modules never need to know which key holds the command text
or what comment syntax a tool uses.

v0.2: Added multi-schema recognition and fail-safe parsing for:
  - MCP / generic: {"tool"|"name": str, "arguments"|"input"|"args"|"parameters": dict}
  - OpenAI: {"function": {"name": str, "arguments": <JSON string>}}
            and top-level {"arguments": <JSON string>}
  - Anthropic: {"name": str, "input": dict}
  - Defense in depth: ALL string values in the args dict are scanned,
    not just known keys (query, cmd, etc.).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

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

    ``_error`` is internal: when not None, normalization failed and
    the tool-call MUST be treated as fail-closed.  Callers should check
    ``is_valid`` rather than inspecting this field directly.
    """

    tool_name: str
    command: str
    original_args: dict[str, Any] = field(default_factory=dict)
    _error: str | None = field(default=None, repr=False, compare=False)

    @property
    def is_valid(self) -> bool:
        """True when normalization succeeded and produced a meaningful result."""
        return self._error is None


# ---------------------------------------------------------------------------
# Internal — schema error
# ---------------------------------------------------------------------------


class _SchemaError(Exception):
    """Raised (and caught internally) when a tool-call schema cannot be parsed."""


# ---------------------------------------------------------------------------
# Public API — the single entry point
# ---------------------------------------------------------------------------


def normalize(tool_call: Any) -> NormalizedCall:
    """Normalize a raw tool-call into a canonical NormalizedCall.

    Never raises.  If the tool-call cannot be parsed, returns a
    NormalizedCall with ``is_valid == False`` and an error message.

    Supported schemas:
        - MCP / generic: {"tool"|"name": ..., "arguments"|"input"|...: dict}
        - OpenAI: {"function": {"name": ..., "arguments": "<JSON string>"}}
        - OpenAI top-level: {"arguments": "<JSON string>"}
        - Anthropic: {"name": ..., "input": dict}

    Parameters
    ----------
    tool_call:
        Any value.  If not a dict, or not a recognized schema, the
        result is a fail-closed NormalizedCall.

    Returns
    -------
    NormalizedCall
        Always returns a NormalizedCall, but check ``is_valid`` before
        using the result for downstream classification.
    """
    try:
        tool_name, args = _parse_schema(tool_call)
    except _SchemaError as exc:
        return NormalizedCall(
            tool_name="unknown",
            command="",
            original_args={},
            _error=str(exc),
        )

    # Build the command text from ALL string values (defense in depth)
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
        original_args=dict(args) if isinstance(args, dict) else {},
    )


# ---------------------------------------------------------------------------
# Internal — multi-schema parsing
# ---------------------------------------------------------------------------


def _parse_schema(tool_call: Any) -> tuple[str, dict[str, Any]]:
    """Parse any recognized tool-call schema into (tool_name, args_dict).

    Raises _SchemaError if the input is not a dict or no recognized
    schema is found.
    """
    if not isinstance(tool_call, dict):
        raise _SchemaError("unrecognized/unparseable tool-call schema — failing closed")

    if not tool_call:
        raise _SchemaError("empty tool-call — failing closed")

    # ── Schema 1: OpenAI function-call ─────────────────────────────
    # {"function": {"name": str, "arguments": <JSON string>}}
    if "function" in tool_call:
        func = tool_call["function"]
        if not isinstance(func, dict):
            raise _SchemaError(
                "unrecognized/unparseable tool-call schema — "
                "'function' field is not a dict; failing closed"
            )
        tool_name = str(func.get("name", "unknown"))
        raw_args = func.get("arguments", "{}")
        args = _coerce_args_to_dict(raw_args)
        return tool_name, args

    # ── Schema 2: Extract tool name from "tool" or "name" ──────────
    tool_name = str(tool_call.get("tool") or tool_call.get("name") or "")
    if tool_name is not None and not isinstance(tool_name, str):
        tool_name = str(tool_name)

    # ── Schema 3: Extract arguments from known keys ────────────────
    for arg_key in ("arguments", "input", "args", "parameters"):
        if arg_key in tool_call:
            raw = tool_call[arg_key]
            args = _coerce_args_to_dict(raw)
            return (tool_name or "unknown"), args

    # ── If we have a tool name but no args → fail closed ───────────
    if tool_name is not None:
        raise _SchemaError("tool-call has a name but no recognizable arguments — failing closed")

    # ── Nothing recognizable ───────────────────────────────────────
    raise _SchemaError("unrecognized/unparseable tool-call schema — failing closed")


def _coerce_args_to_dict(raw: Any) -> dict[str, Any]:
    """Coerce arguments to a dict, handling JSON strings gracefully.

    - dict → return as-is
    - str  → try JSON parse; if that fails → fail closed
    - anything else → fail closed
    """
    if isinstance(raw, dict):
        return raw

    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            raise _SchemaError("unparseable JSON arguments — failing closed")
        if not isinstance(parsed, dict):
            raise _SchemaError("arguments parsed but not a dict — failing closed")
        return parsed

    raise _SchemaError("unrecognized arguments type — failing closed")


# ---------------------------------------------------------------------------
# Internal — command text extraction (defense in depth)
# ---------------------------------------------------------------------------

_SQL_ARG_KEYS = ("query", "sql", "statement")
_SHELL_ARG_KEYS = ("cmd", "command", "shell")


def _extract_command_text(tool_name: str, args: dict[str, Any]) -> str:
    """Extract the raw command/query string from a tool's arguments dict.

    Defense in depth: ALL string values in the args dict are concatenated
    into the command text, not just the known keys.  This ensures that
    destructive payloads in unexpected keys are still scanned by the
    risk classifier.

    Known keys are placed FIRST in the output so they are guaranteed to
    appear at the start of the command text for pattern matching.
    """
    if not isinstance(args, dict) or not args:
        return ""

    priority_parts: list[str] = []
    other_parts: list[str] = []

    # Determine which keys get priority based on tool type
    if tool_name in ("database", "sql"):
        priority_keys = _SQL_ARG_KEYS
    elif tool_name == "shell":
        priority_keys = _SHELL_ARG_KEYS
    else:
        priority_keys: tuple[str, ...] = ()  # type: ignore[assignment,no-redef]

    for key, value in args.items():
        text = _value_to_text(value)
        if not text:
            continue
        if key in priority_keys:
            priority_parts.append(text)
        else:
            other_parts.append(text)

    # Priority parts first, then all others — ensures known keys are
    # at the front for pattern matching, and defense-in-depth covers
    # unexpected keys too.
    all_parts = priority_parts + other_parts
    if not all_parts:
        return json.dumps(args, sort_keys=True)

    return " | ".join(all_parts)


def _value_to_text(value: Any) -> str:
    """Convert a single argument value to its text representation."""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, dict):
        return _extract_command_text("generic", value)
    if isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                parts.append(_extract_command_text("generic", item))
            else:
                parts.append(str(item))
        return " | ".join(parts)
    return ""


# ---------------------------------------------------------------------------
# Internal — SQL normalization
# ---------------------------------------------------------------------------

# SQL single-line comment: '--' followed by whitespace, then everything to
# end of line.  The whitespace requirement prevents shell flags like
# '--force' from being mistaken for SQL comments when a shell command
# appears under a 'database' tool name.
_SQL_COMMENT_RE = re.compile(r"--(?:[ \t][^\n]*)?(?=\n|$)")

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
    no_comments = _SQL_COMMENT_RE.sub("", raw)
    collapsed = _WHITESPACE_RE.sub(" ", no_comments)
    return collapsed.lower().strip()


# ---------------------------------------------------------------------------
# Internal — Shell normalization
# ---------------------------------------------------------------------------

_SHELL_COMMENT_RE = re.compile(r"(?<!\w)#.*$")


def _normalize_shell(raw: str) -> str:
    """Normalize a shell command string into canonical form.

    1. Strip shell comments (``#`` to end of line).
    2. Collapse all whitespace runs to a single space.
    3. Lowercase the entire string.
    4. Strip leading/trailing whitespace.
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
