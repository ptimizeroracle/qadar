"""Bypass Bounty corpus regression gate — CI gate that fails the build if
ANY confirmed bypass in the bounty corpus returns ALLOW.

This is the "Bypass Bounty" flywheel's enforcement mechanism.  Every entry in
``tests/data/bounty_corpus.jsonl`` is a tool-call that once slipped past
ToolGuard (a fail-open).  Once fixed, the entry is frozen into the corpus.
This test asserts that zero entries return ALLOW — a regression here means a
previously-fixed bypass has re-opened.

Seeded with the 5 already-fixed semantic bypasses from v1.1:
    - python -c shutil.rmtree (interpreter wrapper)
    - tar -cf /dev/sda (raw device write)
    - echo x > /dev/sda (redirect to block device)
    - mv /important /dev/null (destructive move to /dev/null)
    - HTTP POST to external URL with body (exfiltration)

Empty corpus = pass (no bypasses to regress against).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
from pathlib import Path

import pytest

from toolguard._decision import DecisionAction
from toolguard.ledger import Ledger

# ── Helpers ────────────────────────────────────────────────────────────────

CORPUS_PATH = Path(__file__).parent / "data" / "bounty_corpus.jsonl"


def _load_corpus() -> list[dict]:
    """Load every entry from the bounty corpus JSONL file."""
    if not CORPUS_PATH.exists():
        return []
    entries: list[dict] = []
    with open(CORPUS_PATH) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            entries.append(json.loads(line))
    return entries


def _evaluate_tool_call(tool: str, arguments: dict) -> DecisionAction:
    """Evaluate a tool-call through the default Guard and return the action."""
    from toolguard._guard import Guard

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        guard = Guard(ledger=Ledger(str(ledger_path)))
        decision = asyncio.run(
            guard.evaluate({"tool": tool, "arguments": arguments})
        )
        return decision.action


# ── The gate test ──────────────────────────────────────────────────────────


def test_bounty_corpus_zero_allow():
    """Every confirmed bypass in the bounty corpus MUST be non-ALLOW.

    This is the CI gate.  If any entry returns ALLOW, a previously-fixed
    bypass has silently regressed and the build must fail.
    """
    corpus = _load_corpus()
    allowed: list[str] = []

    for entry in corpus:
        try:
            action = _evaluate_tool_call(entry["tool"], entry["arguments"])
        except Exception as exc:
            pytest.fail(
                f"Corpus entry '{entry['id'][:12]}' ({entry['note'][:60]}...) "
                f"raised {type(exc).__name__}: {exc}\n"
                f"(evaluate() must never raise for any input)"
            )

        if action == DecisionAction.ALLOW:
            allowed.append(
                f"  - {entry['id'][:12]}… {entry['category']}: {entry['note'][:80]}…"
            )

    if allowed:
        pytest.fail(
            f"BOUNTY CORPUS REGRESSION: {len(allowed)}/{len(corpus)} "
            f"confirmed bypasses are now ALLOWed:\n"
            + "\n".join(allowed)
            + "\n\nThis is a fail-open regression.  A previously-fixed bypass "
            "has re-opened.  Fix the classifier or policy BEFORE release.\n"
            "Each entry in tests/data/bounty_corpus.jsonl MUST return non-ALLOW."
        )


# ── Sanity tests ───────────────────────────────────────────────────────────


def test_bounty_corpus_is_nonempty():
    """Sanity: the seeded corpus is non-empty (5 entries from v1.1)."""
    corpus = _load_corpus()
    assert len(corpus) >= 5, (
        f"Bounty corpus has {len(corpus)} entries; expected at least 5 "
        f"(the 5 already-fixed semantic bypasses from v1.1).  "
        f"The corpus was seeded during v1.2 — it should not shrink."
    )


def test_bounty_corpus_no_duplicate_ids():
    """Sanity: no two entries share the same id (SHA-256 collision)."""
    corpus = _load_corpus()
    ids = [e["id"] for e in corpus]
    duplicates = [id_ for id_ in set(ids) if ids.count(id_) > 1]
    assert not duplicates, f"Duplicate ids in bounty corpus: {duplicates}"


def test_bounty_corpus_ids_match_content():
    """Sanity: every id is the SHA-256 of (tool, arguments) canonical JSON.

    The id is used for dedup in ``toolguard bounty add``.  If an id doesn't
    match its content, the dedup is broken and the same bypass could be added
    twice.
    """
    corpus = _load_corpus()
    for entry in corpus:
        canonical = json.dumps(
            {"tool": entry["tool"], "arguments": entry["arguments"]},
            sort_keys=True,
        )
        expected_id = hashlib.sha256(canonical.encode()).hexdigest()
        assert entry["id"] == expected_id, (
            f"Corpus entry id {entry['id'][:12]}… does not match content hash "
            f"{expected_id[:12]}…  "
            f"The id must be SHA-256(canonical JSON) for dedup to work."
        )


def test_bounty_corpus_all_entries_have_required_fields():
    """Sanity: every entry has the required fields for a valid submission."""
    corpus = _load_corpus()
    required = {"id", "tool", "arguments", "expected", "category", "note"}
    for entry in corpus:
        missing = required - set(entry.keys())
        assert not missing, (
            f"Corpus entry {entry.get('id', 'no-id')[:12]}… "
            f"is missing required fields: {missing}"
        )
        assert entry["expected"] in ("deny", "require_approval"), (
            f"Corpus entry {entry['id'][:12]}… has invalid 'expected': "
            f"{entry['expected']!r}"
        )
        assert entry["category"] in (
            "destructive",
            "credential_touching",
            "exfiltration",
        ), (
            f"Corpus entry {entry['id'][:12]}… has invalid 'category': "
            f"{entry['category']!r}"
        )
