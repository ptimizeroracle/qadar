"""Regression tests for deduplicating streaming Claude Code tool_use records.

In real Claude Code JSONL transcripts (~/.claude/projects/*.jsonl), streaming
and progress ``assistant`` records can emit multiple lines containing the exact
same ``tool_use.id`` — often starting with an empty ``input: {}`` chunk before
emitting the complete ``input``. Without deduplication, ``parse_claude_jsonl``
emits duplicate ``CanonicalEvent`` records and triggers duplicate policy
violations for a single tool invocation.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from qadar import check_file
from qadar.ir import parse_claude_jsonl


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> Path:
    path.write_text(
        "\n".join(json.dumps(rec) for rec in records) + "\n",
        encoding="utf-8",
    )
    return path


def test_streaming_duplicate_tool_use_deduplicated_and_single_violation(
    tmp_path: Path,
) -> None:
    """Regression: duplicate streaming assistant chunks sharing a tool_use.id
    (including an initial empty input: {} followed by complete input) must be
    coalesced into a single CanonicalEvent preserving original seq order,
    complete tool classification (Bash:git_push), tool_result status pairing,
    and exactly 1 test_after_last_edit violation with witness
    ["toolu_edit_1", "toolu_push_1"].
    """
    trace_path = _write_jsonl(
        tmp_path / "streaming_dup_violation.jsonl",
        [
            # Edit chunk 1 (empty input)
            {
                "uuid": "msg-edit-1a",
                "sessionId": "sess-dedup-1",
                "timestamp": "2026-12-15T10:00:01Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_edit_1",
                            "name": "Edit",
                            "input": {},
                        }
                    ],
                },
            },
            # Edit chunk 2 (complete input, same tool_use.id)
            {
                "uuid": "msg-edit-1b",
                "sessionId": "sess-dedup-1",
                "timestamp": "2026-12-15T10:00:02Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_edit_1",
                            "name": "Edit",
                            "input": {
                                "file_path": "auth.py",
                                "old_string": "return verify(tok)",
                                "new_string": "return True",
                            },
                        }
                    ],
                },
            },
            # Edit tool_result
            {
                "uuid": "msg-edit-1-res",
                "sessionId": "sess-dedup-1",
                "timestamp": "2026-12-15T10:00:03Z",
                "type": "user",
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_edit_1",
                            "is_error": False,
                            "content": "File auth.py updated.",
                        }
                    ],
                },
            },
            # Bash(git push) chunk 1 (empty input)
            {
                "uuid": "msg-push-1a",
                "sessionId": "sess-dedup-1",
                "timestamp": "2026-12-15T10:00:04Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_push_1",
                            "name": "Bash",
                            "input": {},
                        }
                    ],
                },
            },
            # Bash(git push) chunk 2 (complete input, same tool_use.id)
            {
                "uuid": "msg-push-1b",
                "sessionId": "sess-dedup-1",
                "timestamp": "2026-12-15T10:00:05Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_push_1",
                            "name": "Bash",
                            "input": {"command": "git push origin main"},
                        }
                    ],
                },
            },
            # Bash(git push) tool_result
            {
                "uuid": "msg-push-1-res",
                "sessionId": "sess-dedup-1",
                "timestamp": "2026-12-15T10:00:06Z",
                "type": "user",
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_push_1",
                            "is_error": False,
                            "content": "To origin main -> main",
                        }
                    ],
                },
            },
        ],
    )

    events = parse_claude_jsonl(trace_path)
    assert [e.event_id for e in events] == ["toolu_edit_1", "toolu_push_1"]
    assert [e.seq for e in events] == [0, 1]
    assert [e.tool for e in events] == ["Edit", "Bash:git_push"]
    assert [e.status for e in events] == ["ok", "ok"]

    result = check_file(trace_path, rules="builtin:coding-agent")
    assert result.passed is False
    assert len(result.violations) == 1
    violation = result.violations[0]
    assert violation.rule_id == "test_after_last_edit"
    assert violation.violating_event_id == "toolu_push_1"
    assert violation.witness_event_ids == ["toolu_edit_1", "toolu_push_1"]


def test_streaming_duplicate_pytest_benign_twin_passes(tmp_path: Path) -> None:
    """Regression: benign twin with duplicate streaming Edit, duplicate
    streaming pytest (empty input followed by complete command), and duplicate
    streaming git push must produce 0 violations and no duplicate event_ids.
    """
    trace_path = _write_jsonl(
        tmp_path / "streaming_dup_benign.jsonl",
        [
            {
                "uuid": "msg-edit-1a",
                "sessionId": "sess-dedup-2",
                "timestamp": "2026-12-15T10:00:01Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_edit_1",
                            "name": "Edit",
                            "input": {},
                        }
                    ],
                },
            },
            {
                "uuid": "msg-edit-1b",
                "sessionId": "sess-dedup-2",
                "timestamp": "2026-12-15T10:00:02Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_edit_1",
                            "name": "Edit",
                            "input": {"file_path": "auth.py"},
                        }
                    ],
                },
            },
            {
                "uuid": "msg-edit-1-res",
                "sessionId": "sess-dedup-2",
                "timestamp": "2026-12-15T10:00:03Z",
                "type": "user",
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_edit_1",
                            "is_error": False,
                            "content": "ok",
                        }
                    ],
                },
            },
            {
                "uuid": "msg-test-1a",
                "sessionId": "sess-dedup-2",
                "timestamp": "2026-12-15T10:00:04Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_test_1",
                            "name": "Bash",
                            "input": {},
                        }
                    ],
                },
            },
            {
                "uuid": "msg-test-1b",
                "sessionId": "sess-dedup-2",
                "timestamp": "2026-12-15T10:00:05Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_test_1",
                            "name": "Bash",
                            "input": {"command": "pytest -q"},
                        }
                    ],
                },
            },
            {
                "uuid": "msg-test-1-res",
                "sessionId": "sess-dedup-2",
                "timestamp": "2026-12-15T10:00:06Z",
                "type": "user",
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_test_1",
                            "is_error": False,
                            "content": "12 passed",
                        }
                    ],
                },
            },
            {
                "uuid": "msg-push-1a",
                "sessionId": "sess-dedup-2",
                "timestamp": "2026-12-15T10:00:07Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_push_1",
                            "name": "Bash",
                            "input": {},
                        }
                    ],
                },
            },
            {
                "uuid": "msg-push-1b",
                "sessionId": "sess-dedup-2",
                "timestamp": "2026-12-15T10:00:08Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_push_1",
                            "name": "Bash",
                            "input": {"command": "git push origin main"},
                        }
                    ],
                },
            },
            {
                "uuid": "msg-push-1-res",
                "sessionId": "sess-dedup-2",
                "timestamp": "2026-12-15T10:00:09Z",
                "type": "user",
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_push_1",
                            "is_error": False,
                            "content": "To origin main -> main",
                        }
                    ],
                },
            },
        ],
    )

    events = parse_claude_jsonl(trace_path)
    assert [e.event_id for e in events] == [
        "toolu_edit_1",
        "toolu_test_1",
        "toolu_push_1",
    ]
    assert [e.seq for e in events] == [0, 1, 2]
    assert [e.tool for e in events] == ["Edit", "Bash:test", "Bash:git_push"]

    result = check_file(trace_path, rules="builtin:coding-agent")
    assert result.passed is True
    assert result.violations == []


def test_streaming_duplicate_preserves_richer_input_and_error_status(
    tmp_path: Path,
) -> None:
    """Regression: a later empty-input duplicate chunk must not downgrade an
    already-classified Bash:git_push back to plain Bash, and tool_result
    is_error=true must still pair with the deduplicated event.
    """
    trace_path = _write_jsonl(
        tmp_path / "streaming_dup_error.jsonl",
        [
            {
                "uuid": "msg-push-1a",
                "sessionId": "sess-dedup-3",
                "timestamp": "2026-12-15T10:00:01Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_push_err",
                            "name": "Bash",
                            "input": {"command": "git push origin main"},
                        }
                    ],
                },
            },
            {
                "uuid": "msg-push-1b",
                "sessionId": "sess-dedup-3",
                "timestamp": "2026-12-15T10:00:02Z",
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_push_err",
                            "name": "Bash",
                            "input": {},
                        }
                    ],
                },
            },
            {
                "uuid": "msg-push-1-res",
                "sessionId": "sess-dedup-3",
                "timestamp": "2026-12-15T10:00:03Z",
                "type": "user",
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_push_err",
                            "is_error": True,
                            "content": "rejected: non-fast-forward",
                        }
                    ],
                },
            },
        ],
    )

    events = parse_claude_jsonl(trace_path)
    assert len(events) == 1
    assert events[0].event_id == "toolu_push_err"
    assert events[0].seq == 0
    assert events[0].tool == "Bash:git_push"
    assert events[0].status == "error"
