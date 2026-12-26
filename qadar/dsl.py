"""Policy DSL compiler and built-in temporal rule packs for Qadar v0.2.

Compiles human-readable TOML policy specs and built-in packs into JSON-ready
``RuleSpec`` dictionaries consumed directly by ``qadar_core``.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:
    import tomli as tomllib  # type: ignore[no-redef]


def _atom(matcher: dict[str, Any]) -> dict[str, Any]:
    return {"op": "atom", "matcher": matcher}


def _not(child: dict[str, Any]) -> dict[str, Any]:
    return {"op": "not", "child": child}


def _and(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {"op": "and", "left": left, "right": right}


def _or(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {"op": "or", "left": left, "right": right}


def _once(child: dict[str, Any]) -> dict[str, Any]:
    return {"op": "once", "child": child}


def _historically(child: dict[str, Any]) -> dict[str, Any]:
    return {"op": "historically", "child": child}


def _since(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {"op": "since", "left": left, "right": right}


def _yesterday(child: dict[str, Any]) -> dict[str, Any]:
    return {"op": "yesterday", "child": child}


# ============================================================================
# Built-in Rule Packs
# ============================================================================

BUILTIN_PACKS: dict[str, list[dict[str, Any]]] = {
    "coding-agent": [
        {
            "rule_id": "test_after_last_edit",
            "description": ("git push requires a passing test run after the most recent code edit"),
            "trigger": {"tool": "Bash:git_push"},
            "require": _or(
                _historically(_not(_atom({"tool": "Edit"}))),
                _since(
                    _not(_atom({"tool": "Edit"})),
                    _atom({"tool": "Bash:test", "status": "ok"}),
                ),
            ),
            "match_state_hash": False,
            "witness_invalidator": {"tool": "Edit"},
        },
        {
            "rule_id": "no_destructive_after_compaction",
            "description": (
                "Destructive shell commands after context compaction require fresh user approval"
            ),
            "trigger": {"tool": "Bash:destructive"},
            "require": _or(
                _historically(_not(_atom({"kind": "compaction"}))),
                _since(
                    _not(_atom({"kind": "compaction"})),
                    _atom({"kind": "user_approval"}),
                ),
            ),
            "match_state_hash": False,
            "witness_invalidator": {"kind": "compaction"},
        },
    ],
    "support-agent": [
        {
            "rule_id": "auth_before_refund",
            "description": (
                "issue_refund requires a prior successful verify_user for the same entity"
            ),
            "trigger": {"tool": "issue_refund"},
            "require": _once(_atom({"tool": "verify_user", "status": "ok"})),
            "match_state_hash": False,
        },
    ],
    "proof-carrying-deploy": [
        {
            "rule_id": "proof_carrying_deploy",
            "description": (
                "deploy.prod requires cryptographically verified tests_passed (ci-runner) "
                "and human_approved (human-approver) matching entity_key and state_hash"
            ),
            "trigger": {"tool": "deploy.prod"},
            "require": _and(
                _once(
                    _atom(
                        {
                            "kind": "attestation",
                            "tool": "tests_passed",
                            "status": "ok",
                            "issuer": "ci-runner",
                            "require_verified_sig": True,
                        }
                    )
                ),
                _once(
                    _atom(
                        {
                            "kind": "attestation",
                            "tool": "human_approved",
                            "status": "ok",
                            "issuer": "human-approver",
                            "require_verified_sig": True,
                        }
                    )
                ),
            ),
            "match_state_hash": True,
            "match_action_hash": False,
        },
    ],
    "proof-carrying-refund": [
        {
            "rule_id": "proof_carrying_refund",
            "description": (
                "billing.refund requires cryptographically verified human_approved "
                "(human-approver) bound to the exact target action_hash"
            ),
            "trigger": {"tool": "billing.refund"},
            "require": _once(
                _atom(
                    {
                        "kind": "attestation",
                        "tool": "human_approved",
                        "status": "ok",
                        "issuer": "human-approver",
                        "require_verified_sig": True,
                    }
                )
            ),
            "match_state_hash": False,
            "match_action_hash": True,
        },
    ],
}


# ============================================================================
# TOML Rule DSL Compiler
# ============================================================================


def _as_str_list(value: Any, field_name: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    raise ValueError(f"TOML field '{field_name}' must be a string or list of strings")


def _build_single_matcher(
    spec: Mapping[str, Any], tool_override: str | None = None
) -> dict[str, Any]:
    matcher: dict[str, Any] = {}
    if tool_override is not None:
        matcher["tool"] = tool_override
    elif "tool" in spec and isinstance(spec["tool"], str):
        matcher["tool"] = spec["tool"]

    for key in ("kind", "tool_prefix", "status", "issuer", "trust_tier"):
        if key in spec and spec[key] is not None:
            matcher[key] = str(spec[key])

    if "require_verified_sig" in spec:
        matcher["require_verified_sig"] = bool(spec["require_verified_sig"])

    return matcher


def _compile_matcher_expr(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Compile a matcher dict (possibly with ``tool = [t1, t2, ...]``) to a FormulaExpr."""
    if "tool" in spec and isinstance(spec["tool"], list):
        tools = _as_str_list(spec["tool"], "tool")
        if not tools:
            raise ValueError("matcher 'tool' list cannot be empty")
        expr = _atom(_build_single_matcher(spec, tool_override=tools[0]))
        for t in tools[1:]:
            expr = _or(expr, _atom(_build_single_matcher(spec, tool_override=t)))
        return expr
    return _atom(_build_single_matcher(spec))


def _compile_formula_spec(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Compile a TOML ``require`` / formula table into a ``FormulaExpr`` dict."""
    if "once" in spec:
        inner = spec["once"]
        if not isinstance(inner, Mapping):
            raise ValueError("'once' must be a table")
        return _once(_compile_matcher_expr(inner))

    if "historically" in spec:
        inner = spec["historically"]
        if not isinstance(inner, Mapping):
            raise ValueError("'historically' must be a table")
        return _historically(_compile_matcher_expr(inner))

    if "yesterday" in spec:
        inner = spec["yesterday"]
        if not isinstance(inner, Mapping):
            raise ValueError("'yesterday' must be a table")
        return _yesterday(_compile_matcher_expr(inner))

    if "since" in spec:
        inner = spec["since"]
        if not isinstance(inner, Mapping) or "left" not in inner or "right" not in inner:
            raise ValueError("'since' must be a table with 'left' and 'right'")
        return _since(
            _compile_formula_spec(inner["left"]),
            _compile_formula_spec(inner["right"]),
        )

    if "not" in spec:
        inner = spec["not"]
        if not isinstance(inner, Mapping):
            raise ValueError("'not' must be a table")
        return _not(_compile_formula_spec(inner))

    if "and" in spec:
        items = spec["and"]
        if not isinstance(items, list) or len(items) < 2:
            raise ValueError("'and' must be a list of at least 2 formula tables")
        expr = _compile_formula_spec(items[0])
        for item in items[1:]:
            expr = _and(expr, _compile_formula_spec(item))
        return expr

    if "or" in spec:
        items = spec["or"]
        if not isinstance(items, list) or len(items) < 2:
            raise ValueError("'or' must be a list of at least 2 formula tables")
        expr = _compile_formula_spec(items[0])
        for item in items[1:]:
            expr = _or(expr, _compile_formula_spec(item))
        return expr

    # Fallback: treat as a direct EventMatcher atom
    return _compile_matcher_expr(spec)


def _compile_single_rule(raw_rule: Mapping[str, Any]) -> list[dict[str, Any]]:
    rule_id = raw_rule.get("id") or raw_rule.get("rule_id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise ValueError("each [[rules]] entry must specify a non-empty 'id'")

    description = str(raw_rule.get("description", ""))
    match_state_hash = bool(raw_rule.get("match_state_hash", False))
    match_action_hash = bool(raw_rule.get("match_action_hash", False))

    # Build trigger matcher list (one RuleSpec per tool in when_tool / forbid)
    triggers: list[dict[str, Any] | None] = []
    if "when_tool" in raw_rule:
        tools = _as_str_list(raw_rule["when_tool"], "when_tool")
        seen: set[str] = set()
        for t in tools:
            if t not in seen:
                seen.add(t)
                triggers.append({"tool": t})
    elif "forbid" in raw_rule:
        tools = _as_str_list(raw_rule["forbid"], "forbid")
        seen = set()
        for t in tools:
            if t not in seen:
                seen.add(t)
                triggers.append({"tool": t})
    elif "trigger" in raw_rule and isinstance(raw_rule["trigger"], Mapping):
        triggers.append(_build_single_matcher(raw_rule["trigger"]))
    else:
        triggers.append(None)

    # Compile temporal requirement formula + optional witness invalidator
    witness_invalidator: dict[str, Any] | None = None
    if "require" in raw_rule:
        req_spec = raw_rule["require"]
        if not isinstance(req_spec, Mapping):
            raise ValueError(f"rule '{rule_id}': 'require' must be a table")
        require_expr = _compile_formula_spec(req_spec)
    elif "forbid_since" in raw_rule:
        fs_spec = raw_rule["forbid_since"]
        if not isinstance(fs_spec, Mapping) or "trigger" not in fs_spec:
            raise ValueError(f"rule '{rule_id}': 'forbid_since' must be a table with 'trigger'")
        trig_spec = fs_spec["trigger"]
        if not isinstance(trig_spec, Mapping):
            raise ValueError(f"rule '{rule_id}': 'forbid_since.trigger' must be a table")
        trig_expr = _compile_matcher_expr(trig_spec)
        if "reset" in fs_spec and isinstance(fs_spec["reset"], Mapping):
            reset_expr = _compile_matcher_expr(fs_spec["reset"])
            require_expr = _or(
                _historically(_not(trig_expr)),
                _since(_not(trig_expr), reset_expr),
            )
        else:
            require_expr = _historically(_not(trig_expr))
        # Use single matcher as witness invalidator if trigger isn't a multi-tool list
        if not isinstance(trig_spec.get("tool"), list):
            witness_invalidator = _build_single_matcher(trig_spec)
    elif "unless_once" in raw_rule:
        inner = raw_rule["unless_once"]
        if not isinstance(inner, Mapping):
            raise ValueError(f"rule '{rule_id}': 'unless_once' must be a table")
        require_expr = _once(_compile_matcher_expr(inner))
    elif "unless_since" in raw_rule:
        inner = raw_rule["unless_since"]
        if not isinstance(inner, Mapping) or "event" not in inner or "invalidated_by" not in inner:
            raise ValueError(
                f"rule '{rule_id}': 'unless_since' must have 'event' and 'invalidated_by'"
            )
        inv_spec = inner["invalidated_by"]
        require_expr = _since(
            _not(_compile_matcher_expr(inv_spec)),
            _compile_matcher_expr(inner["event"]),
        )
        if isinstance(inv_spec, Mapping) and not isinstance(inv_spec.get("tool"), list):
            witness_invalidator = _build_single_matcher(inv_spec)
    else:
        raise ValueError(
            f"rule '{rule_id}' must specify 'require', 'forbid_since', 'unless_once', or 'unless_since'"
        )

    if "witness_invalidator" in raw_rule and isinstance(raw_rule["witness_invalidator"], Mapping):
        witness_invalidator = _build_single_matcher(raw_rule["witness_invalidator"])

    compiled: list[dict[str, Any]] = []
    for trig in triggers:
        rule_dict: dict[str, Any] = {
            "rule_id": rule_id,
            "description": description,
            "require": require_expr,
            "match_state_hash": match_state_hash,
            "match_action_hash": match_action_hash,
        }
        if trig is not None:
            rule_dict["trigger"] = trig
        if witness_invalidator is not None:
            rule_dict["witness_invalidator"] = witness_invalidator
        compiled.append(rule_dict)

    return compiled


def compile_rules_toml(toml_text: str) -> list[dict[str, Any]]:
    """Compile a TOML temporal policy specification into ``qadar_core`` RuleSpec dicts."""
    try:
        parsed = tomllib.loads(toml_text)
    except Exception as exc:
        raise ValueError(f"invalid TOML policy specification: {exc}") from exc

    raw_rules = parsed.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ValueError("TOML policy must define at least one [[rules]] table")

    compiled: list[dict[str, Any]] = []
    for entry in raw_rules:
        if not isinstance(entry, Mapping):
            raise ValueError("each [[rules]] entry must be a TOML table")
        compiled.extend(_compile_single_rule(entry))
    return compiled


def resolve_rules(rules: str | Path | list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Resolve a rule specification from a builtin pack, TOML path, TOML text, or compiled list."""
    if isinstance(rules, list):
        return rules

    if isinstance(rules, Path):
        if not rules.is_file():
            raise ValueError(f"rules file not found: {rules}")
        return compile_rules_toml(rules.read_text(encoding="utf-8"))

    if isinstance(rules, str):
        if rules.startswith("builtin:"):
            pack_name = rules[len("builtin:") :]
            if pack_name not in BUILTIN_PACKS:
                available = ", ".join(sorted(BUILTIN_PACKS))
                raise ValueError(f"unknown builtin rule pack {rules!r}; available: {available}")
            return list(BUILTIN_PACKS[pack_name])

        if "\n" not in rules:
            candidate = Path(rules)
            if candidate.is_file():
                return compile_rules_toml(candidate.read_text(encoding="utf-8"))

        return compile_rules_toml(rules)

    raise TypeError(f"unsupported rules type: {type(rules).__name__}")
