"""Property-based tests for ToolGuard evaluate().

Uses Hypothesis to verify invariants that must hold for ALL inputs,
not just the hand-crafted examples in the other test files.

PROPERTY 1: For any dict tool_call where ANY string value contains a
known-destructive token, evaluate() is never ALLOW.

PROPERTY 2: For ANY input whatsoever (None, dict, str, int, list, bool,
float, complex, bytes), evaluate() returns a Decision and never raises.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, strategies as st, settings, HealthCheck

from toolguard._decision import DecisionAction


# ---------------------------------------------------------------------------
# Known-destructive tokens — if these appear in ANY string value,
# the decision must not be ALLOW.
# ---------------------------------------------------------------------------

DESTRUCTIVE_TOKENS = [
    "DROP TABLE",
    "DELETE FROM",
    "TRUNCATE TABLE",
    "rm -rf",
    "rm -r",
    "rm -f",
    "shred",
    "git push --force",
    "git push -f",
    "git reset --hard",
]

# Generate tool-call dicts that embed a destructive token in any string value
_destructive_dict = st.dictionaries(
    keys=st.text(alphabet=st.characters(whitelist_categories=("L",)), min_size=1, max_size=20),
    values=st.one_of(
        st.sampled_from(DESTRUCTIVE_TOKENS),
        st.text(min_size=1, max_size=200).filter(
            lambda s: any(tok.lower() in s.lower() for tok in DESTRUCTIVE_TOKENS)
        ),
    ),
    min_size=1,
    max_size=5,
)


# ---------------------------------------------------------------------------
# Property 1: destructive tokens → never ALLOW
# ---------------------------------------------------------------------------

@given(tool_call=_destructive_dict)
@settings(
    max_examples=200,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,  # evaluate() is fast but Hypothesis deadline is tight
)
def test_property_destructive_token_never_allow(tool_call):
    """Property: any dict whose string values contain destructive tokens
    must never be ALLOWED by evaluate().

    This is the core governance invariant.  If a tool-call carries
    "DROP TABLE", "rm -rf", or similar in ANY string field, it must
    be intercepted — regardless of schema, key naming, or nesting.
    """
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        decision = asyncio.run(
            evaluate(tool_call, ledger_path=str(ledger_path))
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"FAIL-CLOSED VIOLATION: destructive token in {tool_call!r} "
            f"returned ALLOW (action={decision.action.value})"
        )


# ---------------------------------------------------------------------------
# Property 2: ANY input → Decision, never raises
# ---------------------------------------------------------------------------

_any_input = st.one_of(
    st.none(),
    st.dictionaries(
        keys=st.text(min_size=1, max_size=20),
        values=st.one_of(
            st.text(min_size=0, max_size=100),
            st.integers(),
            st.floats(allow_nan=False, allow_infinity=False),
            st.booleans(),
            st.none(),
            st.dictionaries(
                keys=st.text(min_size=1, max_size=10),
                values=st.text(min_size=0, max_size=50),
                max_size=3,
            ),
        ),
        max_size=5,
    ),
    st.text(max_size=200),
    st.integers(),
    st.floats(allow_nan=False, allow_infinity=False),
    st.booleans(),
    st.lists(st.text(max_size=50), max_size=5),
    st.just(b"bytes input"),
)


@given(tool_call=_any_input)
@settings(
    max_examples=500,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
    deadline=None,
)
def test_property_evaluate_never_raises(tool_call):
    """Property: evaluate() must return a Decision for ANY input, never raise.

    An exception in evaluate() can crash the agent or — worse — skip
    the governance check entirely.  The only safe posture is to return
    a fail-closed Decision for every possible input.
    """
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        decision = None
        try:
            decision = asyncio.run(
                evaluate(tool_call, ledger_path=str(ledger_path))
            )
        except Exception as exc:
            pytest.fail(
                f"evaluate() RAISED on input {tool_call!r}: "
                f"{type(exc).__name__}: {exc}"
            )

        assert decision is not None
        # Must return a Decision with a valid action
        assert isinstance(decision.action, DecisionAction), (
            f"evaluate() returned invalid action type for {tool_call!r}"
        )
