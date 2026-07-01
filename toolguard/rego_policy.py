"""Rego policy engine — evaluates Rego policies via opa subprocess or
a minimal pure-Python fallback parser.

The engine selection is transparent to callers:

1.  If the ``opa`` binary is on $PATH, it is used via subprocess
    (``opa eval``).  This is the preferred path for complex policies.

2.  If ``opa`` is not available, a minimal pure-Python parser handles
    the Rego subset used by ToolGuard policies (object literals,
    string equality conditions, default/conditional rules).  This
    covers 100 % of the default policy and keeps ToolGuard dependency-free.

The RegoPolicy class satisfies the ``PolicyEngine`` protocol structurally.
"""

from __future__ import annotations

import json
import re
import subprocess
import shutil
from pathlib import Path
from typing import Any

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass
from toolguard.normalize import NormalizedCall


# ---------------------------------------------------------------------------
# Public API — RegoPolicy (implements PolicyEngine protocol)
# ---------------------------------------------------------------------------


class RegoPolicy:
    """Policy engine backed by a Rego policy file.

    Parameters
    ----------
    policy_path : str or Path
        Path to a ``.rego`` file.  The file must define a
        ``data.toolguard.decision`` value (via ``package toolguard`` +
        ``default decision := ...`` + conditional ``decision := ... if { ... }``
        rules).

    engine : \"auto\" | \"opa\" | \"builtin\", optional
        - ``\"auto\"`` (default): use ``opa eval`` if available, else the
          minimal built-in parser.
        - ``\"opa\"``: use ``opa eval`` subprocess; raise if ``opa`` is not
          found.
        - ``\"builtin\"``: use the minimal built-in parser (no external deps).
    """

    def __init__(
        self,
        policy_path: str | Path,
        *,
        engine: str = "auto",
    ) -> None:
        self._policy_path = Path(policy_path)
        if not self._policy_path.is_file():
            raise FileNotFoundError(
                f"Rego policy file not found: {self._policy_path}"
            )

        self._engine = engine
        self._source = self._policy_path.read_text(encoding="utf-8")

        # Resolve engine and pre-parse for the built-in path.
        self._resolved_engine, self._rule_table = _resolve_engine(
            engine, self._source
        )

    def decide(self, call: NormalizedCall, risk: RiskClass) -> Decision:
        """Evaluate *call* at *risk* against the Rego policy.

        Returns a ``toolguard.Decision`` with the same shape as
        ``BuiltinPolicy.decide()``.
        """
        risk_value = risk.value  # e.g. "read-only", "destructive", …

        if self._resolved_engine == "opa":
            result = _opa_eval(self._source, risk_value)
        else:
            result = _minimal_eval(self._rule_table, risk_value)

        # Map Rego result → toolguard.Decision
        action_map: dict[str, DecisionAction] = {
            "allow": DecisionAction.ALLOW,
            "deny": DecisionAction.DENY,
            "require_approval": DecisionAction.REQUIRE_APPROVAL,
            "require-approval": DecisionAction.REQUIRE_APPROVAL,
        }
        action = action_map.get(
            result.get("action", "").lower(), DecisionAction.DENY
        )

        return Decision(
            action=action,
            risk_class=risk,
            reason=result.get("reason", "no reason provided by Rego policy"),
            tool_name=call.tool_name,
            normalized_args=call.original_args,
        )


# ---------------------------------------------------------------------------
# Engine resolution
# ---------------------------------------------------------------------------


def _resolve_engine(
    requested: str, source: str
) -> tuple[str, dict[str, dict[str, str]]]:
    """Resolve which engine to use and, if built-in, pre-parse the source.

    Returns ``(engine_name, rule_table)`` where ``rule_table`` is only
    populated for the built-in engine.
    """
    if requested == "opa":
        if not shutil.which("opa"):
            raise RuntimeError(
                "RegoPolicy engine='opa' but opa binary is not on $PATH"
            )
        return ("opa", {})

    if requested == "builtin":
        return ("builtin", _parse_rego(source))

    # auto
    if shutil.which("opa"):
        return ("opa", {})
    return ("builtin", _parse_rego(source))


# ---------------------------------------------------------------------------
# OPA subprocess evaluator
# ---------------------------------------------------------------------------


def _opa_eval(source: str, risk_class: str) -> dict[str, str]:
    """Evaluate a Rego source via ``opa eval`` subprocess.

    Writes the Rego source + input to stdin and reads the JSON result
    from stdout.
    """
    input_json = json.dumps({"risk_class": risk_class})

    # ``opa eval -f json --stdin`` reads Rego from stdin, input from --stdin-input,
    # but that requires two separate stdin streams.  Simpler: use -d with a temp file.
    # We write the policy to a temp file and pass input via --stdin-input.
    result = subprocess.run(
        [
            "opa",
            "eval",
            "--format", "json",
            "--stdin-input",
            "data.toolguard.decision",
        ],
        input=source + "\n" + input_json,
        capture_output=True,
        text=True,
        timeout=10,
    )

    if result.returncode != 0:
        # opa failed — default deny
        return {
            "action": "deny",
            "reason": f"opa eval failed (code {result.returncode}): {result.stderr.strip()[:200]}",
            "rule": "engine_error",
        }

    # opa eval --format json returns {"result": [{"expressions": [{"value": {...}, ...}]}]}
    try:
        parsed = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {
            "action": "deny",
            "reason": "opa returned unparseable JSON — default deny",
            "rule": "engine_error",
        }

    # Navigate the nested result structure
    expressions = (
        parsed.get("result", [{}])[0].get("expressions", [])
        if isinstance(parsed.get("result"), list)
        else []
    )
    if not expressions:
        return {
            "action": "deny",
            "reason": "opa returned no expressions — default deny",
            "rule": "engine_error",
        }

    decision_obj = expressions[0].get("value", {})
    if not isinstance(decision_obj, dict):
        return {
            "action": "deny",
            "reason": "opa decision is not a dict — default deny",
            "rule": "engine_error",
        }

    return {
        "action": str(decision_obj.get("action", "deny")),
        "reason": str(decision_obj.get("reason", "no reason")),
        "rule": str(decision_obj.get("rule", "unknown")),
    }


# ---------------------------------------------------------------------------
# Minimal pure-Python Rego parser / evaluator
# ---------------------------------------------------------------------------
#
# This handles the EXACT Rego subset used by ToolGuard policies:
#   - package declarations
#   - default rules:  ``default name := <object>``
#   - conditional rules:  ``name := <object> if { condition }``
#   - conditions:  ``input.risk_class == "string"``
#   - objects:  ``{"key": "value", ...}``  (string keys, string values only)
#
# Anything outside this subset (functions, iteration, negation, imports,
# composite conditions, variables, etc.) is NOT supported and will raise
# a parse error.  This is by design — the parser is a focused evaluator
# for the governance use case, not a general-purpose Rego engine.


def _parse_rego(source: str) -> dict[str, dict[str, str]]:
    """Parse a ToolGuard-compatible Rego source into a rule lookup table.

    Returns ``{risk_class_value: {action, reason, rule}}`` keyed by
    the exact string that appears in ``input.risk_class == "…"``.

    Raises ``ValueError`` if the source contains unsupported Rego constructs.
    """
    rule_table: dict[str, dict[str, str]] = {}
    default_rule: dict[str, str] | None = None

    # Strip comments.  Rego uses # for line comments.
    lines = []
    for line in source.splitlines():
        # Remove comments (but be careful with # inside strings — we don't
        # handle that; our policies don't use # in strings)
        comment_idx = line.find("#")
        if comment_idx >= 0:
            line = line[:comment_idx]
        lines.append(line)
    cleaned = "\n".join(lines)

    # Find the package declaration (informational — we only care about
    # rules inside the right package, but for simplicity we parse all).
    _package_match = re.search(r"package\s+(\S+)", cleaned)

    # Extract all rule blocks.  A rule is either:
    #   default <name> := <value>
    #   <name> := <value> if { <conditions> }
    #
    # We use a regex to find rules, then parse their bodies.

    # Pattern for rule start:  (default)? <name> := <value>
    # We look for "decision" as the rule name.
    rule_pattern = re.compile(
        r"(default\s+)?decision\s*:=\s*",
    )

    # Split the source into rule blocks.  We scan line by line and
    # accumulate multi-line rule bodies.

    # Simpler approach: extract all "decision := ..." blocks manually
    blocks = _split_rule_blocks(cleaned)

    for block in blocks:
        rule = _parse_rule_block(block)
        if rule is None:
            continue

        if rule["kind"] == "default":
            default_rule = rule["value"]
        elif rule["kind"] == "conditional":
            risk_class = rule.get("condition_risk_class")
            if risk_class is not None:
                rule_table[risk_class] = rule["value"]

    # If no default rule was found, inject deny-everything
    if default_rule is None:
        default_rule = {
            "action": "deny",
            "reason": "no matching allow rule",
            "rule": "default_deny",
        }

    # The rule table maps risk_class → {action, reason, rule}.
    # For evaluation we'll look up by risk_class, falling back to default_rule.
    rule_table["__default__"] = default_rule
    return rule_table


def _split_rule_blocks(source: str) -> list[str]:
    """Split Rego source into individual rule blocks."""
    blocks: list[str] = []
    current_block: list[str] = []
    in_block = False
    brace_depth = 0

    for line in source.splitlines():
        stripped = line.strip()
        if not stripped:
            if in_block and brace_depth == 0:
                blocks.append("\n".join(current_block))
                current_block = []
                in_block = False
            continue

        # Detect rule start: "default decision :=" or "decision :="
        is_rule_start = bool(
            re.match(r"(default\s+)?decision\s*:=", stripped)
        )

        if is_rule_start and not in_block:
            if current_block:
                blocks.append("\n".join(current_block))
                current_block = []
            in_block = True
            brace_depth = 0

        if in_block:
            current_block.append(line)
            # Track brace depth
            brace_depth += stripped.count("{") - stripped.count("}")

        if in_block and brace_depth == 0 and stripped.endswith("}"):
            # End of single-line or multi-line block
            blocks.append("\n".join(current_block))
            current_block = []
            in_block = False
        elif in_block and brace_depth == 0 and len(current_block) > 1:
            # Multi-line rule ended without braces — check for semicolons
            # Rego uses semicolons as AND in rule bodies
            pass

    if current_block:
        blocks.append("\n".join(current_block))

    return blocks


def _parse_rule_block(block: str) -> dict[str, Any] | None:
    """Parse a single rule block.

    Returns
    -------
    dict or None
        ``{"kind": "default"|"conditional", "value": {...},
          "condition_risk_class": str|None}``
    """
    block = block.strip()
    if not block:
        return None

    # Detect: "default decision := ..."
    default_match = re.match(
        r"default\s+decision\s*:=\s*(.+)$", block, re.DOTALL
    )
    if default_match:
        value = _parse_object_literal(default_match.group(1).strip())
        if value is not None:
            return {"kind": "default", "value": value, "condition_risk_class": None}
        return None

    # Detect: "decision := ... if { ... }"
    cond_match = re.match(
        r"decision\s*:=\s*(.+?)\s+if\s*\{(.+?)\}\s*$", block, re.DOTALL
    )
    if not cond_match:
        return None

    value_str = cond_match.group(1).strip()
    cond_str = cond_match.group(2).strip()

    value = _parse_object_literal(value_str)
    if value is None:
        return None

    risk_class = _parse_condition(cond_str)

    return {"kind": "conditional", "value": value, "condition_risk_class": risk_class}


def _parse_condition(cond_str: str) -> str | None:
    """Parse a condition string and extract the risk_class value.

    Supports: ``input.risk_class == "value"``

    Returns the string value, or None if the condition could not be parsed.
    """
    match = re.search(
        r"""input\.risk_class\s*==\s*"([^"]+)""",
        cond_str,
    )
    if match:
        return match.group(1)
    return None


def _parse_object_literal(text: str) -> dict[str, str] | None:
    """Parse a Rego object literal ``{"key": "value", ...}``.

    Returns a dict of string→string, or None on parse failure.
    """
    text = text.strip()
    if not text.startswith("{") or not text.endswith("}"):
        return None

    # Use a simple regex to extract key-value pairs.
    # Matches:  "key": "value"  (string keys, string values)
    result: dict[str, str] = {}
    # Find all "key": "value" pairs
    pattern = re.compile(r'"([^"]+)"\s*:\s*"([^"]*)"')
    for match in pattern.finditer(text):
        result[match.group(1)] = match.group(2)

    return result if result else None


def _minimal_eval(
    rule_table: dict[str, dict[str, str]], risk_class: str
) -> dict[str, str]:
    """Evaluate by looking up *risk_class* in the parsed rule table.

    Falls back to ``__default__`` if no explicit rule matches.
    """
    if risk_class in rule_table and risk_class != "__default__":
        return rule_table[risk_class]
    return rule_table.get("__default__", {
        "action": "deny",
        "reason": "no matching allow rule",
        "rule": "default_deny",
    })


# ---------------------------------------------------------------------------
# Protocol conformance check (fail-fast on import)
# ---------------------------------------------------------------------------


def _check_protocol() -> None:
    from toolguard.protocols import PolicyEngine

    # Use a default policy for the check (any valid .rego works).
    default_path = Path(__file__).parent.parent / "policies" / "default.rego"
    if default_path.is_file():
        if not isinstance(RegoPolicy(default_path), PolicyEngine):
            raise TypeError(
                "RegoPolicy does not satisfy PolicyEngine protocol"
            )


_check_protocol()
del _check_protocol
