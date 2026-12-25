"""Offline deterministic trajectory verification delegating to ``qadar_core``."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from qadar import _native as qadar_core
from qadar.dsl import resolve_rules
from qadar.ir import CanonicalEvent, load_trace


@dataclass(frozen=True)
class RuleViolation:
    """Structured temporal policy violation with minimal witness event IDs."""

    rule_id: str
    entity_key: str
    violating_event_id: str
    seq: int
    message: str
    witness_event_ids: list[str] = field(default_factory=list)

    @property
    def event_id(self) -> str:
        """Alias for ``violating_event_id`` matching ``qadar-core`` JSON."""
        return self.violating_event_id

    @classmethod
    def from_core_dict(cls, data: Mapping[str, Any]) -> RuleViolation:
        return cls(
            rule_id=str(data["rule_id"]),
            entity_key=str(data["entity_key"]),
            violating_event_id=str(data["event_id"]),
            seq=int(data["seq"]),
            message=str(data["message"]),
            witness_event_ids=[str(eid) for eid in data.get("witness_event_ids", [])],
        )


@dataclass(frozen=True)
class CheckResult:
    """Result of evaluating a trace against a set of temporal rules."""

    passed: bool
    violations: list[RuleViolation]
    event_count: int


def _serialize_events(
    events: Sequence[CanonicalEvent | Mapping[str, Any]],
) -> list[dict[str, Any]]:
    serialized: list[dict[str, Any]] = []
    for ev in events:
        if isinstance(ev, CanonicalEvent):
            serialized.append(ev.to_dict())
        else:
            serialized.append(CanonicalEvent.from_dict(ev).to_dict())
    return serialized


def check_events(
    events: Sequence[CanonicalEvent | Mapping[str, Any]],
    *,
    rules: str | Path | list[dict[str, Any]],
) -> CheckResult:
    """Evaluate a sequence of canonical events using the Rust ``qadar_core`` engine."""
    compiled_rules = resolve_rules(rules)
    serialized_events = _serialize_events(events)

    raw_result = qadar_core.evaluate_trace_json(
        json.dumps(serialized_events),
        json.dumps(compiled_rules),
    )
    parsed = json.loads(raw_result)
    violations = [RuleViolation.from_core_dict(v) for v in parsed.get("violations", [])]
    return CheckResult(
        passed=bool(parsed["passed"]),
        violations=violations,
        event_count=int(parsed["event_count"]),
    )


def check_file(
    path: str | Path,
    *,
    rules: str | Path | list[dict[str, Any]],
) -> CheckResult:
    """Load a trace file (Claude JSONL or OTLP JSON) and verify it fail-closed."""
    events = load_trace(path)
    return check_events(events, rules=rules)
