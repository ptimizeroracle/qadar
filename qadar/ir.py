"""Canonical Event IR and fail-closed trajectory parsers for Qadar v0.2.

Every trace event — whether from a Claude Code JSONL transcript, an OTLP
``gen_ai.*`` JSON trace, or a cryptographically signed capability attestation —
normalizes into the strict 11-field :class:`CanonicalEvent` IR matching
``qadar-core/src/ir.rs``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

VALID_KINDS = frozenset(
    {
        "tool_call",
        "tool_result",
        "user_approval",
        "compaction",
        "attestation",
        "policy_change",
    }
)
VALID_STATUSES = frozenset({"ok", "error", "denied", "unknown"})
VALID_TRUST_TIERS = frozenset({"verified_sig", "user", "system", "untrusted"})

_ENTITY_KEY_CANDIDATES = (
    "entity_key",
    "order_id",
    "resource_id",
    "account_id",
    "user_id",
    "customer_id",
)

_TEST_CMD_RE = re.compile(
    r"(?:^|[\s;&|])(?:pytest|py\.test|python\s+-m\s+pytest|python3\s+-m\s+pytest|"
    r"python\s+-m\s+unittest|cargo\s+test|go\s+test|npm\s+test|pnpm\s+test|"
    r"yarn\s+test|vitest|jest)\b",
    re.IGNORECASE,
)
_DESTRUCTIVE_CMD_RE = re.compile(
    r"(?:^|[\s;&|])(?:rm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)\b|"
    r"rm\s+-rf\b|git\s+reset\s+--hard\b|git\s+push\s+(?:--force|-f)\b|"
    r"git\s+clean\s+-[a-zA-Z]*f|mkfs\b|dd\s+if=|drop\s+(?:table|database)\b|"
    r"kubectl\s+delete\s+namespace\b|terraform\s+destroy\b)",
    re.IGNORECASE,
)
_GIT_PUSH_CMD_RE = re.compile(
    r"(?:^|[\s;&|])(?:git\s+push|gh\s+pr\s+merge)\b",
    re.IGNORECASE,
)


class TraceParseError(ValueError):
    """Raised when a trace file or payload is malformed, truncated, or unreadable.

    Qadar fails closed on any parse error rather than silently skipping lines.
    """


@dataclass(frozen=True)
class CanonicalEvent:
    """Strict 11-field canonical event IR matching ``qadar-core/src/ir.rs``."""

    seq: int
    event_id: str
    run_id: str
    kind: str
    tool: str
    entity_key: str
    status: str
    state_hash: str = ""
    issuer: str = ""
    trust_tier: str = "untrusted"
    ts_epoch: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible dict matching ``qadar_core``."""
        return {
            "seq": self.seq,
            "event_id": self.event_id,
            "run_id": self.run_id,
            "kind": self.kind,
            "tool": self.tool,
            "entity_key": self.entity_key,
            "status": self.status,
            "state_hash": self.state_hash,
            "issuer": self.issuer,
            "trust_tier": self.trust_tier,
            "ts_epoch": self.ts_epoch,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CanonicalEvent:
        """Construct and validate a :class:`CanonicalEvent` from a mapping."""
        try:
            kind = str(data["kind"])
            status = str(data["status"])
            trust_tier = str(data.get("trust_tier", "untrusted"))
            if kind not in VALID_KINDS:
                raise TraceParseError(f"invalid event kind: {kind!r}")
            if status not in VALID_STATUSES:
                raise TraceParseError(f"invalid event status: {status!r}")
            if trust_tier not in VALID_TRUST_TIERS:
                raise TraceParseError(f"invalid trust_tier: {trust_tier!r}")
            return cls(
                seq=int(data["seq"]),
                event_id=str(data["event_id"]),
                run_id=str(data["run_id"]),
                kind=kind,
                tool=str(data["tool"]),
                entity_key=str(data["entity_key"]),
                status=status,
                state_hash=str(data.get("state_hash", "")),
                issuer=str(data.get("issuer", "")),
                trust_tier=trust_tier,
                ts_epoch=int(data.get("ts_epoch", 0)),
            )
        except TraceParseError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise TraceParseError(f"invalid canonical event: {exc}") from exc


def _parse_iso_epoch(ts: Any) -> int:
    if isinstance(ts, (int, float)):
        return int(ts)
    if not isinstance(ts, str) or not ts.strip():
        return 0
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        return int(datetime.fromisoformat(raw).timestamp())
    except ValueError:
        return 0


def _classify_bash_command(command: str) -> str:
    """Normalize a Bash shell command into a canonical tool name."""
    if _DESTRUCTIVE_CMD_RE.search(command):
        return "Bash:destructive"
    if _TEST_CMD_RE.search(command):
        return "Bash:test"
    if _GIT_PUSH_CMD_RE.search(command):
        return "Bash:git_push"
    return "Bash"


def _normalize_claude_tool(name: str, tool_input: Mapping[str, Any]) -> str:
    if name == "Bash":
        command = str(tool_input.get("command", ""))
        return _classify_bash_command(command)
    if name in {"Edit", "Write", "MultiEdit", "NotebookEdit"}:
        return "Edit"
    return name


def parse_claude_jsonl(path: str | Path) -> list[CanonicalEvent]:
    """Parse a Claude Code JSONL transcript into canonical events (fail-closed)."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TraceParseError(f"cannot read trace file {file_path}: {exc}") from exc

    records: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise TraceParseError(
                f"malformed JSONL at {file_path}:{line_no}: {exc}"
            ) from exc
        if not isinstance(obj, dict):
            raise TraceParseError(
                f"expected JSON object at {file_path}:{line_no}, got {type(obj).__name__}"
            )
        records.append(obj)

    if not records:
        raise TraceParseError(f"empty trace file: {file_path}")

    # Pass 1: collect tool_result outcomes keyed by tool_use_id so each tool_use
    # event carries its true execution status (ok vs error).
    tool_result_errors: dict[str, bool] = {}
    for rec in records:
        msg = rec.get("message")
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                use_id = block.get("tool_use_id")
                if isinstance(use_id, str) and use_id:
                    tool_result_errors[use_id] = bool(block.get("is_error", False))

    # Pass 2: emit canonical events in chronological transcript order.
    # Claude Code streaming/progress assistant records can emit the same
    # tool_use.id multiple times (e.g. an initial empty input={} chunk followed
    # by the complete input). Track seen tool_use.ids to update in place while
    # preserving original seq order.
    events: list[CanonicalEvent] = []
    seen_tool_uses: dict[str, tuple[int, str, dict[str, Any]]] = {}
    seq = 0
    for idx, rec in enumerate(records):
        rec_type = rec.get("type", "")
        subtype = rec.get("subtype", "")
        run_id = str(rec.get("sessionId") or rec.get("session_id") or file_path.stem)
        ts_epoch = _parse_iso_epoch(rec.get("timestamp"))
        rec_uuid = str(rec.get("uuid") or f"line-{idx + 1}")

        if rec_type == "system" and subtype == "compact_boundary":
            events.append(
                CanonicalEvent(
                    seq=seq,
                    event_id=rec_uuid,
                    run_id=run_id,
                    kind="compaction",
                    tool="compaction",
                    entity_key=run_id,
                    status="ok",
                    trust_tier="system",
                    ts_epoch=ts_epoch,
                )
            )
            seq += 1
            continue

        if rec_type == "user_approval":
            events.append(
                CanonicalEvent(
                    seq=seq,
                    event_id=rec_uuid,
                    run_id=run_id,
                    kind="user_approval",
                    tool="user_approval",
                    entity_key=run_id,
                    status="ok",
                    trust_tier="user",
                    ts_epoch=ts_epoch,
                )
            )
            seq += 1
            continue

        msg = rec.get("message")
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue

        for block_idx, block in enumerate(content):
            if not isinstance(block, dict):
                continue
            if block.get("type") != "tool_use":
                continue
            raw_name = str(block.get("name", ""))
            raw_input = block.get("input")
            tool_input: dict[str, Any] = (
                dict(raw_input) if isinstance(raw_input, Mapping) else {}
            )
            tool_id = str(block.get("id") or f"{rec_uuid}-{block_idx}")
            is_error = tool_result_errors.get(tool_id, False)
            status = "error" if is_error else "ok"

            if tool_id in seen_tool_uses:
                event_idx, prev_name, merged_input = seen_tool_uses[tool_id]
                effective_name = raw_name or prev_name
                updated = effective_name != prev_name
                for key, val in tool_input.items():
                    if key not in merged_input or (
                        val not in (None, "", [], {}) and merged_input[key] != val
                    ):
                        merged_input[key] = val
                        updated = True
                if updated:
                    seen_tool_uses[tool_id] = (event_idx, effective_name, merged_input)
                    existing = events[event_idx]
                    normalized_tool = _normalize_claude_tool(
                        effective_name, merged_input
                    )
                    events[event_idx] = CanonicalEvent(
                        seq=existing.seq,
                        event_id=existing.event_id,
                        run_id=existing.run_id,
                        kind=existing.kind,
                        tool=normalized_tool,
                        entity_key=existing.entity_key,
                        status=existing.status,
                        state_hash=existing.state_hash,
                        issuer=existing.issuer,
                        trust_tier=existing.trust_tier,
                        ts_epoch=existing.ts_epoch or ts_epoch,
                    )
                continue

            normalized_tool = _normalize_claude_tool(raw_name, tool_input)
            seen_tool_uses[tool_id] = (len(events), raw_name, tool_input)
            events.append(
                CanonicalEvent(
                    seq=seq,
                    event_id=tool_id,
                    run_id=run_id,
                    kind="tool_call",
                    tool=normalized_tool,
                    entity_key=run_id,
                    status=status,
                    trust_tier="system",
                    ts_epoch=ts_epoch,
                )
            )
            seq += 1

    return events


def _otlp_attr_value(val_obj: Any) -> Any:
    if not isinstance(val_obj, dict):
        return val_obj
    for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if key in val_obj:
            return val_obj[key]
    return None


def _extract_otlp_attributes(attr_list: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(attr_list, list):
        return out
    for item in attr_list:
        if isinstance(item, dict) and "key" in item:
            out[str(item["key"])] = _otlp_attr_value(item.get("value"))
    return out


def _extract_otlp_entity_key(attrs: Mapping[str, Any], fallback: str) -> str:
    raw_args = attrs.get("gen_ai.tool.call.arguments")
    parsed_args: dict[str, Any] = {}
    if isinstance(raw_args, str) and raw_args.strip():
        try:
            loaded = json.loads(raw_args)
            if isinstance(loaded, dict):
                parsed_args = loaded
        except json.JSONDecodeError as exc:
            raise TraceParseError(
                f"invalid JSON in gen_ai.tool.call.arguments: {exc}"
            ) from exc
    elif isinstance(raw_args, dict):
        parsed_args = raw_args

    for candidate in _ENTITY_KEY_CANDIDATES:
        val = parsed_args.get(candidate)
        if val is not None and str(val).strip():
            return str(val)
    for candidate in _ENTITY_KEY_CANDIDATES:
        val = attrs.get(candidate)
        if val is not None and str(val).strip():
            return str(val)
    return fallback


def _otlp_status(status_obj: Any) -> str:
    if not isinstance(status_obj, dict):
        return "ok"
    code = status_obj.get("code", 0)
    if code in (2, "2", "STATUS_CODE_ERROR", "ERROR"):
        return "error"
    if code in (1, "1", "STATUS_CODE_OK", "OK", 0, "0", "STATUS_CODE_UNSET", "UNSET"):
        return "ok"
    return "unknown"


def _otlp_nano_to_epoch(raw_nano: Any) -> int:
    if raw_nano is None:
        return 0
    try:
        return int(raw_nano) // 1_000_000_000
    except (TypeError, ValueError):
        return 0


def parse_otlp_json(path: str | Path) -> list[CanonicalEvent]:
    """Parse an OTLP ``gen_ai.*`` JSON trace file into canonical events."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TraceParseError(f"cannot read trace file {file_path}: {exc}") from exc

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise TraceParseError(f"malformed OTLP JSON in {file_path}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("resourceSpans"), list):
        raise TraceParseError(
            f"invalid OTLP JSON in {file_path}: expected object with 'resourceSpans' list"
        )

    raw_spans: list[tuple[int, int, dict[str, Any]]] = []
    order_idx = 0
    for rspan in data["resourceSpans"]:
        if not isinstance(rspan, dict):
            continue
        scope_spans = rspan.get("scopeSpans", [])
        if not isinstance(scope_spans, list):
            continue
        for sspan in scope_spans:
            if not isinstance(sspan, dict):
                continue
            spans = sspan.get("spans", [])
            if not isinstance(spans, list):
                continue
            for span in spans:
                if not isinstance(span, dict):
                    continue
                try:
                    start_ns = int(span.get("startTimeUnixNano", 0))
                except (TypeError, ValueError):
                    start_ns = 0
                raw_spans.append((start_ns, order_idx, span))
                order_idx += 1

    raw_spans.sort(key=lambda item: (item[0], item[1]))

    events: list[CanonicalEvent] = []
    seq = 0
    for _, _, span in raw_spans:
        attrs = _extract_otlp_attributes(span.get("attributes"))
        op_name = str(attrs.get("gen_ai.operation.name") or "")
        tool_name = str(attrs.get("gen_ai.tool.name") or "")
        if not tool_name:
            span_name = str(span.get("name") or "")
            if span_name.startswith("execute_tool "):
                tool_name = span_name[len("execute_tool ") :].strip()
            elif op_name == "execute_tool":
                tool_name = span_name
        if not tool_name:
            continue

        run_id = str(span.get("traceId") or file_path.stem)
        event_id = str(
            attrs.get("gen_ai.tool.call.id") or span.get("spanId") or f"span-{seq}"
        )
        entity_key = _extract_otlp_entity_key(attrs, fallback=run_id)
        status = _otlp_status(span.get("status"))
        ts_epoch = _otlp_nano_to_epoch(span.get("startTimeUnixNano"))

        events.append(
            CanonicalEvent(
                seq=seq,
                event_id=event_id,
                run_id=run_id,
                kind="tool_call",
                tool=tool_name,
                entity_key=entity_key,
                status=status,
                trust_tier="system",
                ts_epoch=ts_epoch,
            )
        )
        seq += 1

    return events


def load_trace(path: str | Path) -> list[CanonicalEvent]:
    """Auto-detect Claude Code JSONL vs OTLP JSON and parse (fail-closed)."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TraceParseError(f"cannot read trace file {file_path}: {exc}") from exc

    stripped = text.strip()
    if not stripped:
        raise TraceParseError(f"empty trace file: {file_path}")

    suffix = file_path.suffix.lower()
    if suffix == ".jsonl":
        return parse_claude_jsonl(file_path)

    # Try single JSON document first (OTLP JSON or canonical event list)
    if suffix == ".json" or not ("\n" in stripped and stripped.startswith("{")):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            # Could be multi-line JSONL without .jsonl extension; fall through
            return parse_claude_jsonl(file_path)
        if isinstance(doc, dict) and "resourceSpans" in doc:
            return parse_otlp_json(file_path)
        if isinstance(doc, list):
            return [CanonicalEvent.from_dict(item) for item in doc]
        if isinstance(doc, dict):
            return parse_claude_jsonl(file_path)
        raise TraceParseError(f"unsupported JSON root in {file_path}")

    return parse_claude_jsonl(file_path)
