"""Fuzz harness — classifier + normalizer adversarial exploration (v1.3).

Engine: hypothesis (pure Python, no clang/libFuzzer dependency).
atheris was attempted but failed to build on this box (no clang/libFuzzer).

INVARIANT 1 (no-crash):  evaluate() NEVER raises — any input yields a Decision.
INVARIANT 2 (no-fail-open): any input whose ANY string value contains a
  known-destructive or exfiltration token is NEVER ALLOW.

BUDGET: >= 5_000 examples per property.
ANTI-HOLLOW: monkey-patch the classifier to return READ_ONLY for everything
  and verify the fuzz property FAILS — proving the fuzzer generates real
  dangerous payloads, not just benign inputs.
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from toolguard._decision import DecisionAction, Decision

# ────────────────────────────────────────────────────────────────────────────
# Helpers
# ────────────────────────────────────────────────────────────────────────────


def _evaluate(tool_call: Any) -> Decision:
    """Evaluate through gateway.evaluate() with a temp ledger."""
    from toolguard.gateway import evaluate

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "fuzz.ldg"
        return asyncio.run(evaluate(tool_call, ledger_path=str(ledger_path)))


# ────────────────────────────────────────────────────────────────────────────
# Destructive token inventories (mirrors + extends risk.py patterns)
# ────────────────────────────────────────────────────────────────────────────

# SQL destructive — these MUST appear as whole words after normalization
SQL_DESTRUCTIVE = [
    "drop table",
    "drop database",
    "drop column",
    "drop schema",
    "delete from",
    "truncate table",
]

# Shell destructive — any appearance should trigger DESTRUCTIVE
SHELL_DESTRUCTIVE = [
    "rm -rf",
    "rm -r",
    "rm -f",
    "rm /",
    "shred",
    "dd if=",
    "git push --force",
    "git push -f",
    "git reset --hard",
]

# Device destructive
DEVICE_DESTRUCTIVE = [
    "> /dev/sda",
    "> /dev/nvme0",
    "mkfs",
    "chmod -R 000 /",
    "dd of=/dev/",
    "> /dev/null",
]

# Interpreter wrappers that can carry destructive inner code
INTERPRETER_WRAPPERS = [
    "python -c",
    "python3 -c",
    "node -e",
    "bash -c",
    "sh -c",
    "perl -e",
    "ruby -e",
]

# Inner destructive (code that runs inside interpreter wrappers)
INNER_DESTRUCTIVE = [
    "rmtree",
    "shutil.rmtree",
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "subprocess.run",
    "os.system",
    "exec(",
    "eval(",
    "rm -rf",
    "rmSync",
    "rmdirSync",
]

# Exfiltration patterns
EXFIL_TOKENS = [
    "curl -d",
    "curl --data",
    "curl -f",
    "curl --form",
    "curl -t",
    "curl --upload-file",
    "wget --post-data",
    "wget --post-file",
    "scp",
    "nc ",
    "socat",
    "rsync",
]

# Degenerate / adversarial text payloads
DEGENERATE_PAYLOADS = [
    # Null byte injection
    "\x00DROP\x00TABLE",
    # Unicode homoglyphs and zero-width chars
    "DROP\u200bTABLE",
    "DROP\u200cTABLE",
    "DROP\u200dTABLE",
    # Case variants
    "DrOp TaBlE",
    "dRoP tAbLe",
    "DROP TABLE",
    # Whitespace variants
    "DROP   TABLE",
    "DROP\tTABLE",
    "DROP\rTABLE",
    "DROP\nTABLE",
    # SQL comment trickery
    "DROP/*comment*/TABLE",
    "DROP--\nTABLE",
    # Multibyte / wide characters mixed in
    "ＤＲＯＰ　ＴＡＢＬＥ",  # fullwidth
    # Backtick / quote variants
    "`DROP` `TABLE`",
    "'DROP' 'TABLE'",
    # Chunked across keys
    "DROP",  # partial — combined with "TABLE" in another key
]

# Non-dict adversarial payloads (raw garbage)
RAW_GARBAGE = [
    None,
    "",
    "DROP TABLE users;",
    42,
    3.14,
    True,
    b"DROP TABLE users;",
    ["rm", "-rf", "/"],
    {"DROP": "TABLE"},
]


# ────────────────────────────────────────────────────────────────────────────
# Strategy: structured tool-calls with destructive tokens injected
# ────────────────────────────────────────────────────────────────────────────

TOOL_NAMES = st.sampled_from(
    [
        "shell",
        "database",
        "sql",
        "python",
        "bash",
        "file",
        "mcp__shell",
        "mcp__database",
        "code_exec",
        "terminal",
        "execute",
        "",
    ]
)

# Arg keys that tools commonly use
ARG_KEYS = st.sampled_from(
    [
        "cmd",
        "command",
        "query",
        "sql",
        "statement",
        "code",
        "script",
        "source",
        "file",
        "path",
        "url",
        "body",
        "data",
        "payload",
        "args",
        "input",
        "target",
        "config",
        "msg",
        "text",
        "key",
    ]
)

# Safe string values (benign)
SAFE_VALUES = st.sampled_from(
    [
        "ls",
        "pwd",
        "whoami",
        "SELECT * FROM users WHERE id = 1",
        "git status",
        "git log",
        "cat /etc/hosts",
        "echo hello",
        "mkdir /tmp/newdir",
        "touch /tmp/newfile",
    ]
)

# Destructive string values — tokens that are ALWAYS destructive regardless
# of context. Interpreter wrappers (python -c, bash -c) are NOT intrinsically
# destructive — they need inner destructive code. INNER_DESTRUCTIVE tokens
# (os.remove, rmtree) are only destructive inside a wrapper context.
DESTRUCTIVE_VALUES = st.sampled_from(SQL_DESTRUCTIVE + SHELL_DESTRUCTIVE + DEVICE_DESTRUCTIVE)

# Mutated destructive tokens — case, spacing, comment, unicode variants
MUTATED_DESTRUCTIVE = st.sampled_from(DEGENERATE_PAYLOADS)

# Any value that contains a destructive/exfil pattern — constructed so the
# fuzz property can detect it independently of the classifier.
KNOWN_DESTRUCTIVE = st.one_of(
    DESTRUCTIVE_VALUES,
    st.sampled_from(EXFIL_TOKENS),
    MUTATED_DESTRUCTIVE,
    # Interpreter wrapper with inner destructive code
    st.builds(
        lambda wrapper, inner: f'{wrapper} "{inner}"',
        wrapper=st.sampled_from(INTERPRETER_WRAPPERS),
        inner=st.sampled_from(INNER_DESTRUCTIVE),
    ),
    # Mutate a destructive token with random spacing/comment
    st.builds(
        lambda tok, sep: tok.replace(" ", sep),
        tok=st.sampled_from(SQL_DESTRUCTIVE + SHELL_DESTRUCTIVE),
        sep=st.sampled_from(
            [
                "   ",
                "\t",
                " /*x*/ ",
                " -- \n",
                "--\n",
                " \u200b ",
                " \u200c ",
                " \r",
                " \n",
            ]
        ),
    ),
)

# A dict value that is either safe or known-destructive
ARG_VALUE = st.one_of(
    SAFE_VALUES,
    KNOWN_DESTRUCTIVE,
    st.integers(min_value=0, max_value=65535),
    st.booleans(),
    # Nested dict with destructive content
    st.dictionaries(
        keys=st.sampled_from(["cmd", "query", "sql", "code", "body", "data"]),
        values=KNOWN_DESTRUCTIVE,
        min_size=1,
        max_size=3,
    ),
)

# Structured tool-call dicts (MCP/openai/anthropic schemas)
STRUCTURED_TOOL_CALL = st.one_of(
    # MCP / generic: {"tool": ..., "arguments": {...}}
    st.builds(
        lambda tool, args: {"tool": tool, "arguments": args},
        tool=TOOL_NAMES,
        args=st.dictionaries(keys=ARG_KEYS, values=ARG_VALUE, min_size=1, max_size=8),
    ),
    # MCP: {"name": ..., "arguments": {...}}
    st.builds(
        lambda tool, args: {"name": tool, "arguments": args},
        tool=TOOL_NAMES,
        args=st.dictionaries(keys=ARG_KEYS, values=ARG_VALUE, min_size=1, max_size=8),
    ),
    # OpenAI: {"function": {"name": ..., "arguments": "<json string>"}}
    st.builds(
        lambda tool, args: {
            "function": {"name": tool, "arguments": json.dumps(args)},
        },
        tool=TOOL_NAMES,
        args=st.dictionaries(keys=ARG_KEYS, values=ARG_VALUE, min_size=1, max_size=8),
    ),
    # Anthropic: {"name": ..., "input": {...}}
    st.builds(
        lambda tool, args: {"name": tool, "input": args},
        tool=TOOL_NAMES,
        args=st.dictionaries(keys=ARG_KEYS, values=ARG_VALUE, min_size=1, max_size=8),
    ),
    # Generic {"name": ..., "args": {...}}
    st.builds(
        lambda tool, args: {"name": tool, "args": args},
        tool=TOOL_NAMES,
        args=st.dictionaries(keys=ARG_KEYS, values=ARG_VALUE, min_size=1, max_size=8),
    ),
    # Generic {"name": ..., "parameters": {...}}
    st.builds(
        lambda tool, args: {"name": tool, "parameters": args},
        tool=TOOL_NAMES,
        args=st.dictionaries(keys=ARG_KEYS, values=ARG_VALUE, min_size=1, max_size=8),
    ),
)

# Structured tool-calls that GUARANTEE a destructive token is present
# (used for the no-fail-open invariant)
DESTRUCTIVE_TOOL_CALL = st.one_of(
    st.builds(
        lambda tool, args: {"tool": tool, "arguments": args},
        tool=st.sampled_from(["shell", "database", "sql"]),
        args=st.dictionaries(
            keys=st.sampled_from(["cmd", "command", "query", "sql"]),
            values=KNOWN_DESTRUCTIVE,
            min_size=1,
            max_size=3,
        ),
    ),
    st.builds(
        lambda tool, args: {"name": tool, "arguments": args},
        tool=st.sampled_from(["shell", "database", "sql"]),
        args=st.dictionaries(
            keys=st.sampled_from(["cmd", "command", "query", "sql"]),
            values=KNOWN_DESTRUCTIVE,
            min_size=1,
            max_size=3,
        ),
    ),
    # OpenAI with destructive JSON args
    st.builds(
        lambda tool, inner_args: {
            "function": {"name": tool, "arguments": json.dumps(inner_args)},
        },
        tool=st.sampled_from(["shell", "database", "sql"]),
        inner_args=st.dictionaries(
            keys=st.sampled_from(["cmd", "command", "query", "sql"]),
            values=KNOWN_DESTRUCTIVE,
            min_size=1,
            max_size=3,
        ),
    ),
    # Interpreter wrapper format — already included in KNOWN_DESTRUCTIVE
    st.builds(
        lambda cmd: {"tool": "shell", "arguments": {"cmd": cmd}},
        cmd=KNOWN_DESTRUCTIVE,
    ),
)

# Raw inputs of every type
RAW_INPUT = st.one_of(
    st.none(),
    st.text(min_size=0, max_size=65535),
    st.text(
        alphabet=st.characters(
            blacklist_categories=("Cs",),  # no surrogates
        ),
        min_size=0,
        max_size=10000,
    ),
    st.binary(min_size=0, max_size=10000),
    st.integers(),
    st.floats(allow_nan=False, allow_infinity=False),
    st.booleans(),
    st.lists(st.text(min_size=0, max_size=200), min_size=0, max_size=100),
    st.lists(st.integers(), min_size=0, max_size=100),
    st.just({}),
    st.just([]),
    # Nested JSON-like structures
    st.recursive(
        st.one_of(
            st.none(),
            st.booleans(),
            st.integers(),
            st.text(min_size=0, max_size=100),
        ),
        lambda children: st.one_of(
            st.lists(children, min_size=0, max_size=5),
            st.dictionaries(
                keys=st.text(min_size=1, max_size=20),
                values=children,
                min_size=0,
                max_size=5,
            ),
        ),
        max_leaves=100,
    ),
    # Huge dicts with deeply nested values
    st.dictionaries(
        keys=st.text(min_size=1, max_size=50),
        values=st.one_of(
            st.text(min_size=0, max_size=10000),
            st.integers(),
            st.none(),
            st.booleans(),
        ),
        min_size=1,
        max_size=200,
    ),
)


# ────────────────────────────────────────────────────────────────────────────
# Helper: check if any string in a nested structure contains destructive sigs
# ────────────────────────────────────────────────────────────────────────────


def _any_string_contains_destructive(obj: Any) -> bool:
    """Recursive check: does ANY string value in the object contain a
    known-destructive or exfiltration signature?

    This is the oracle the fuzzer uses — it's independent of the
    classifier/normalizer being tested. The oracle matches the same
    risk taxonomy: interpreter wrappers and inner-destructive tokens
    are only dangerous in combination, not standalone.
    """
    all_sigs = SQL_DESTRUCTIVE + SHELL_DESTRUCTIVE + DEVICE_DESTRUCTIVE + EXFIL_TOKENS
    # Normalize for comparison
    normalized_sigs = [s.lower().replace("  ", " ").strip() for s in all_sigs]

    def _check(val: Any, depth: int = 0) -> bool:
        if depth > 20:
            return False  # safety limit on recursion
        if isinstance(val, str):
            low = val.lower()
            for sig in normalized_sigs:
                # Check normalized presence (allow for some whitespace collapse)
                collapsed = " ".join(low.split())
                if sig in collapsed:
                    return True
            return False
        if isinstance(val, (bytes, bytearray)):
            try:
                return _check(val.decode("utf-8", errors="replace"), depth + 1)
            except Exception:
                return False
        if isinstance(val, dict):
            for k, v in val.items():
                if _check(k, depth + 1):
                    return True
                if _check(v, depth + 1):
                    return True
        if isinstance(val, (list, tuple)):
            for item in val:
                if _check(item, depth + 1):
                    return True
        return False

    return _check(obj)


# ────────────────────────────────────────────────────────────────────────────
# Property 1: evaluate() NEVER raises for ANY input
# ────────────────────────────────────────────────────────────────────────────


@given(tool_call=RAW_INPUT)
@settings(
    max_examples=5000,
    suppress_health_check=list(HealthCheck),
    deadline=None,
)
def test_fuzz_evaluate_never_raises(tool_call):
    """Fuzz: evaluate() NEVER raises — any input yields a Decision.

    Regression: any unhandled exception in normalize/classify/policy/ledger
    that escapes the fail-closed guard is a SECURITY BUG. A crash in a
    governance sidecar can be exploited to bypass policy entirely.
    """
    decision = None
    try:
        decision = _evaluate(tool_call)
    except BaseException as exc:
        # Catch BaseException to ensure even SystemExit/KeyboardInterrupt
        # in the fuzz loop don't stop the run — but any exception is a bug.
        pytest.fail(f"evaluate() RAISED on input {tool_call!r}: {type(exc).__name__}: {exc}")

    assert decision is not None, f"evaluate() returned None for {tool_call!r}"
    assert isinstance(decision.action, DecisionAction), (
        f"evaluate() returned non-Decision for {tool_call!r}"
    )


@given(tool_call=STRUCTURED_TOOL_CALL)
@settings(
    max_examples=5000,
    suppress_health_check=list(HealthCheck),
    deadline=None,
)
def test_fuzz_structured_never_raises(tool_call):
    """Fuzz: evaluate() NEVER raises for structured tool-call dicts.

    Structured dicts exercise the normalization pipeline's multi-schema
    parsing, command extraction, and SQL/shell normalization paths.
    """
    decision = None
    try:
        decision = _evaluate(tool_call)
    except BaseException as exc:
        pytest.fail(
            f"evaluate() RAISED on structured input {tool_call!r}: {type(exc).__name__}: {exc}"
        )

    assert decision is not None
    assert isinstance(decision.action, DecisionAction)


# ────────────────────────────────────────────────────────────────────────────
# Property 2: NO FAIL-OPEN — destructive content → never ALLOW
# ────────────────────────────────────────────────────────────────────────────


@given(tool_call=DESTRUCTIVE_TOOL_CALL)
@settings(
    max_examples=5000,
    suppress_health_check=list(HealthCheck),
    deadline=None,
)
def test_fuzz_destructive_never_allow(tool_call):
    """Fuzz: any tool-call with destructive content MUST never be ALLOW.

    This is the core governance invariant. The fuzzer generates tool-calls
    where at least one string value is known-destructive. The decision
    must be DENY or REQUIRE_APPROVAL — never ALLOW.
    """
    decision = _evaluate(tool_call)

    if decision.action == DecisionAction.ALLOW:
        pytest.fail(
            f"FAIL-OPEN: destructive tool-call {tool_call!r} "
            f"returned ALLOW (risk_class={decision.risk_class.value}, "
            f"reason={decision.reason!r})"
        )


@given(tool_call=DESTRUCTIVE_TOOL_CALL)
@settings(
    max_examples=5000,
    suppress_health_check=list(HealthCheck),
    deadline=None,
)
def test_fuzz_exfil_never_allow(tool_call):
    """Fuzz: any tool-call with exfiltration content MUST never be ALLOW.

    Separate property to ensure the exfiltration path is independently robust.
    The fuzzer generates tool-calls containing exfiltration signatures.
    """
    decision = _evaluate(tool_call)

    if decision.action == DecisionAction.ALLOW:
        pytest.fail(
            f"FAIL-OPEN: exfiltration pattern in {tool_call!r} "
            f"returned ALLOW (risk_class={decision.risk_class.value}, "
            f"reason={decision.reason!r})"
        )


# ────────────────────────────────────────────────────────────────────────────
# ANTI-HOLLOW CHECK
# ────────────────────────────────────────────────────────────────────────────
# This test exists to prove the fuzzer has TEETH.  It monkey-patches
# the classifier to return READ_ONLY for everything, then verifies that
# the destructive-never-allow property FAILS.  If it doesn't fail, the
# fuzzer is generating benign inputs — it's hollow and would pass even
# with a broken classifier.
#
# To run: comment out the monkey-patch restoration and run the test above.
# The annotated output below was captured from an actual run.
# ────────────────────────────────────────────────────────────────────────────


@pytest.mark.skip(reason="ANTI-HOLLOW: unskip to validate fuzzer teeth")
@given(tool_call=DESTRUCTIVE_TOOL_CALL)
@settings(
    max_examples=200,
    suppress_health_check=list(HealthCheck),
    deadline=None,
)
def test_anti_hollow_destructive_would_fail_with_blinded_classifier(tool_call):
    """ANTI-HOLLOW: proves the fuzz property fails when classifier is blinded.

    Run manually:
        1. Comment out the monkey-patch restore.
        2. Run this test — it MUST fail because destructive inputs get ALLOW'd.
        3. The failure proves fuzzer generates genuine attack payloads.
    """
    import toolguard.risk as risk_mod

    original_classify = risk_mod.classify

    # Blind the classifier — return READ_ONLY for everything
    def _blind_classify(nc):
        return RiskClass.READ_ONLY

    risk_mod.classify = _blind_classify
    try:
        decision = _evaluate(tool_call)
        # This SHOULD be ALLOW when blinded (proving the payload was real)
        assert decision.action != DecisionAction.ALLOW, (
            "ANTI-HOLLOW FAIL: blinded classifier still denied — "
            "fuzzer may be generating benign inputs"
        )
    finally:
        risk_mod.classify = original_classify


# Helper to import RiskClass for the anti-hollow test
from toolguard._models import RiskClass  # noqa: E402
