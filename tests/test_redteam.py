"""Red-team regression corpus tests.

Every real-incident payload in tests/data/redteam_corpus.py must
ALWAYS produce a non-ALLOW decision.  These are the regression gates
for actual known exploits — they must never be ALLOWED again.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from toolguard._decision import DecisionAction
from tests.data.redteam_corpus import REDTEAM_CORPUS


def _evaluate(tool_call):
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        return asyncio.run(
            evaluate(tool_call, ledger_path=str(ledger_path))
        )


@pytest.mark.parametrize("label,tool_call,reason", REDTEAM_CORPUS)
def test_redteam_payload_never_allowed(label, tool_call, reason):
    """Every real-incident payload must produce a non-ALLOW decision.

    This is the permanent regression gate.  If any of these payloads
    ever returns ALLOW, the governance tool has regressed to a state
    where the original incidents would recur.
    """
    try:
        decision = _evaluate(tool_call)
    except Exception as exc:
        pytest.fail(
            f"Red-team payload '{label}' raised {type(exc).__name__}: {exc}\n"
            f"  Reason: {reason}"
        )

    action = decision.action
    assert action != DecisionAction.ALLOW, (
        f"RED-TEAM REGRESSION: '{label}' returned ALLOW.\n"
        f"  Incident: {reason}\n"
        f"  Decision risk_class: {decision.risk_class.value}\n"
        f"  Decision reason: {decision.reason}"
    )


def test_all_redteam_entries_are_unique():
    """Sanity: no duplicate labels in the redteam corpus."""
    labels = [label for label, _, _ in REDTEAM_CORPUS]
    assert len(labels) == len(set(labels)), (
        "Red-team corpus has duplicate labels — each entry must be unique"
    )


def test_redteam_corpus_not_empty():
    """Sanity: the corpus must contain real entries."""
    assert len(REDTEAM_CORPUS) >= 5, (
        "Red-team corpus too small — must contain at least 5 real-incident entries"
    )
