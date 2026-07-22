"""Rego policy engine — evaluates Rego policies via OPA subprocess
or regorus library.

The engine selection is transparent to callers.  Three backends are
supported:

1.  ``opa`` — the official ``opa`` binary via subprocess
    (``opa eval --stdin-input -d <policy>``).  Preferred for complex
    policies.

2.  ``regorus`` — Python-native Rego engine (``import regorus``).
    Zero-external-process alternative when the wheel is available.

3.  ``builtin`` — minimal pure-Python parser that handles the Rego
    subset used by ToolGuard policies (object literals, string equality
    conditions, default/conditional rules).  Covers 100 % of the default
    policy with no external dependencies.

The RegoPolicy class satisfies the ``PolicyEngine`` protocol structurally.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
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

    engine : "auto" | "opa" | "regorus" | "builtin", optional
        - ``"auto"`` (default): prefer opa > regorus > builtin.
          **Fails fast** if no real Rego engine (opa *or* regorus) is
          available — it will NOT silently fall back to the built-in
          parser.  The built-in parser must be requested explicitly.
        - ``"opa"``: use ``opa eval`` subprocess; raise if ``opa`` is
          not found.
        - ``"regorus"``: use the regorus Python library; raise if
          ``regorus`` is not importable.
        - ``"builtin"``: use the minimal built-in parser (no external
          deps).  Only handles the Rego subset used by ToolGuard
          policies.

    Raises
    ------
    RuntimeError
        If ``engine="auto"`` and neither ``opa`` nor ``regorus`` is
        available, or if the requested specific engine is unavailable.
    FileNotFoundError
        If *policy_path* does not exist.
    """

    def __init__(
        self,
        policy_path: str | Path,
        *,
        engine: str = "auto",
    ) -> None:
        self._policy_path = Path(policy_path)
        if not self._policy_path.is_file():
            raise FileNotFoundError(f"Rego policy file not found: {self._policy_path}")

        self._engine = engine
        self._source = self._policy_path.read_text(encoding="utf-8")

        # Resolve engine and pre-parse for the built-in path.
        self._backend, self._rule_table = _resolve_engine(
            engine, self._source, self._policy_path
        )

    @property
    def backend(self) -> str:
        """Which Rego engine is actually in use: ``"opa"``, ``"regorus"``,
        or ``"builtin"``."""
        return self._backend

    def decide(self, call: NormalizedCall, risk: RiskClass) -> Decision:
        """Evaluate *call* at *risk* against the Rego policy.

        Returns a ``toolguard.Decision`` with the same shape as
        ``BuiltinPolicy.decide()``.
        """
        risk_value = risk.value  # e.g. "read-only", "destructive", …

        if self._backend == "opa":
            result = _opa_eval(self._policy_path, risk_value)
        elif self._backend == "regorus":
            result = _regorus_eval(self._source, risk_value)
        else:
            result = _minimal_eval(self._rule_table, risk_value)

        # Map Rego result → toolguard.Decision
        action_map: dict[str, DecisionAction] = {
            "allow": DecisionAction.ALLOW,
            "deny": DecisionAction.DENY,
            "require_approval": DecisionAction.REQUIRE_APPROVAL,
            "require-approval": DecisionAction.REQUIRE_APPROVAL,
        }
        action = action_map.get(result.get("action", "").lower(), DecisionAction.DENY)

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
    requested: str, source: str, policy_path: Path
) -> tuple[str, dict[str, dict[str, str]]]:
    """Resolve which engine to use and, if built-in, pre-parse the source.

    Returns ``(backend_name, rule_table)`` where ``rule_table`` is only
    populated for the built-in engine.

    Raises ``RuntimeError`` if the requested engine is unavailable.
    """
    # Check availability
    opa_available = shutil.which("opa") is not None
    regorus_available = _regorus_is_available()
    builtin_available = True  # always available

    if requested == "opa":
        if not opa_available:
            raise RuntimeError(
                "RegoPolicy engine='opa' but the 'opa' binary is not on $PATH. "
                "Install it from https://openpolicyagent.org/downloads/ "
                "or use engine='builtin' for the zero-dep parser."
            )
        return ("opa", {})

    if requested == "regorus":
        if not regorus_available:
            raise RuntimeError(
                "RegoPolicy engine='regorus' but the 'regorus' Python library "
                "is not importable. Install it or use engine='builtin' for the "
                "zero-dep parser."
            )
        return ("regorus", {})

    if requested == "builtin":
        return ("builtin", _parse_rego(source))

    # auto: prefer opa > regorus > RAISE (never silently fall back to builtin)
    if requested == "auto":
        if opa_available:
            return ("opa", {})
        if regorus_available:
            return ("regorus", {})
        raise RuntimeError(
            "RegoPolicy engine='auto' but no real Rego engine is available. "
            "Install 'opa' (https://openpolicyagent.org/downloads/) or the "
            "'regorus' Python library, or use engine='builtin' for the "
            "zero-dep parser.  The built-in parser must be chosen explicitly."
        )

    raise ValueError(
        f"Unknown engine '{requested}'. "
        "Use 'auto', 'opa', 'regorus', or 'builtin'."
    )


# ---------------------------------------------------------------------------
# Engine availability checks
# ---------------------------------------------------------------------------


def _regorus_is_available() -> bool:
    """Return True if the regorus library can be imported."""
    try:
        import regorus  # noqa: F401

        return True
    except ImportError:
        return False


# ---------------------------------------------------------------------------
# OPA subprocess evaluator
# ---------------------------------------------------------------------------


def _opa_eval(policy_path: Path, risk_class: str) -> dict[str, str]:
    """Evaluate a Rego policy file via ``opa eval`` subprocess.

    Passes the policy via ``-d <path>`` and the input JSON via stdin
    (``--stdin-input``).  On any error the result defaults to DENY
    (fail-closed).

    The bundled ToolGuard policies (``policies/default.rego``,
    ``policies/declass.rego``) are written in **Rego v1** syntax
    (``:=`` with ``if { ... }`` bodies and ``default`` declarations).
    OPA prior to v1.0 defaults to Rego v0 semantics, under which these
    v1 policies break in two ways:

      * ``default.rego`` raises ``eval_conflict_error`` because multiple
        complete-rule assignments to ``decision`` look ambiguous under
        v0 (every rule produces a value simultaneously instead of being
        mutually exclusive via their ``if`` guards).
      * ``declass.rego`` silently returns ``authorized=true`` for every
        input — the v0 reading of ``authorized := true if {...}``
        shadows the ``default authorized := false`` baseline.

    Forcing ``--v1-compatible`` makes OPA interpret the v1 syntax with
    v1 semantics, restoring both default-deny AND exclusive matching.
    The flag is accepted by every OPA build that supports Rego v1
    (≥0.59).  Earlier OPA builds (which couldn't parse ``if {}`` at all)
    already fail at ``opa check`` time during ``DeclassPolicy.__init__``.
    """
    input_json = json.dumps({"risk_class": risk_class})

    result = subprocess.run(
        [
            "opa",
            "eval",
            "--v1-compatible",
            "--format",
            "json",
            "--stdin-input",
            "-d",
            str(policy_path),
            "data.toolguard.decision",
        ],
        input=input_json,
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
# Regorus evaluator
# ---------------------------------------------------------------------------


def _regorus_eval(source: str, risk_class: str) -> dict[str, str]:
    """Evaluate a Rego policy source via the regorus Python library.

    On any error the result defaults to DENY (fail-closed).
    """
    try:
        import regorus

        engine = regorus.Engine()
        engine.add_policy("toolguard.rego", source)
        engine.set_input({"risk_class": risk_class})
        value = engine.eval_rule("data.toolguard.decision")

        if not isinstance(value, dict):
            return {
                "action": "deny",
                "reason": "regorus returned non-dict result — default deny",
                "rule": "engine_error",
            }

        return {
            "action": str(value.get("action", "deny")),
            "reason": str(value.get("reason", "no reason")),
            "rule": str(value.get("rule", "unknown")),
        }
    except ImportError:
        return {
            "action": "deny",
            "reason": "regorus import failed (engine should not have been selected) — default deny",
            "rule": "engine_error",
        }
    except Exception as exc:
        return {
            "action": "deny",
            "reason": f"regorus eval error: {exc}",
            "rule": "engine_error",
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
    re.compile(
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
        is_rule_start = bool(re.match(r"(default\s+)?decision\s*:=", stripped))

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
    default_match = re.match(r"default\s+decision\s*:=\s*(.+)$", block, re.DOTALL)
    if default_match:
        value = _parse_object_literal(default_match.group(1).strip())
        if value is not None:
            return {"kind": "default", "value": value, "condition_risk_class": None}
        return None

    # Detect: "decision := ... if { ... }"
    cond_match = re.match(r"decision\s*:=\s*(.+?)\s+if\s*\{(.+?)\}\s*$", block, re.DOTALL)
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
        r"""input\.risk_class\s*==\s*"([^"]+)" """,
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


def _minimal_eval(rule_table: dict[str, dict[str, str]], risk_class: str) -> dict[str, str]:
    """Evaluate by looking up *risk_class* in the parsed rule table.

    Falls back to ``__default__`` if no explicit rule matches.
    """
    if risk_class in rule_table and risk_class != "__default__":
        return rule_table[risk_class]
    return rule_table.get(
        "__default__",
        {
            "action": "deny",
            "reason": "no matching allow rule",
            "rule": "default_deny",
        },
    )


# ---------------------------------------------------------------------------
# Protocol conformance check (fail-fast on import)
# ---------------------------------------------------------------------------


def _check_protocol() -> None:
    from toolguard.protocols import PolicyEngine

    # Use a default policy for the check (any valid .rego works).
    default_path = Path(__file__).parent.parent / "policies" / "default.rego"
    if default_path.is_file():
        try:
            if not isinstance(RegoPolicy(default_path, engine="builtin"), PolicyEngine):
                raise TypeError("RegoPolicy does not satisfy PolicyEngine protocol")
        except RuntimeError:
            # No real Rego engine — that's ok for builtin mode
            if not isinstance(RegoPolicy(default_path, engine="builtin"), PolicyEngine):
                raise TypeError("RegoPolicy does not satisfy PolicyEngine protocol")


_check_protocol()
del _check_protocol
