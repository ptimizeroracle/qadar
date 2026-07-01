"""Tests for the toolguard CLI."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from toolguard._decision import DecisionAction

# ---------------------------------------------------------------------------
# Policy resolution
# ---------------------------------------------------------------------------


def test_resolve_builtin():
    """builtin spec returns BuiltinPolicy."""
    from toolguard.builtin_policy import BuiltinPolicy
    from toolguard.cli import _resolve_policy

    policy = _resolve_policy("builtin")
    assert isinstance(policy, BuiltinPolicy)


def test_resolve_rego_with_prefix():
    """rego:path spec returns RegoPolicy."""
    from toolguard.cli import _resolve_policy
    from toolguard.rego_policy import RegoPolicy

    policy = _resolve_policy("rego:policies/default.rego")
    assert isinstance(policy, RegoPolicy)


def test_resolve_rego_by_path():
    """.rego file path returns RegoPolicy."""
    from toolguard.cli import _resolve_policy
    from toolguard.rego_policy import RegoPolicy

    policy = _resolve_policy("policies/default.rego")
    assert isinstance(policy, RegoPolicy)


def test_resolve_unknown_raises():
    """Unknown policy spec raises ValueError."""
    from toolguard.cli import _resolve_policy

    with pytest.raises(ValueError, match="Unknown policy spec"):
        _resolve_policy("nonexistent")


def test_resolve_missing_rego_file_raises():
    """Missing .rego file raises FileNotFoundError."""
    from toolguard.cli import _resolve_policy

    with pytest.raises(FileNotFoundError):
        _resolve_policy("rego:nonexistent.rego")


# ---------------------------------------------------------------------------
# Decision formatting
# ---------------------------------------------------------------------------


def test_format_decision_json():
    """JSON output is valid JSON with expected keys."""
    from toolguard._decision import Decision
    from toolguard._models import RiskClass
    from toolguard.cli import _format_decision

    d = Decision(
        action=DecisionAction.ALLOW,
        risk_class=RiskClass.READ_ONLY,
        reason="test reason",
        tool_name="shell",
        normalized_args={"cmd": "ls"},
        decision_id="abc123",
    )
    output = _format_decision(d, as_json=True)
    parsed = json.loads(output)
    assert parsed["action"] == "allow"
    assert parsed["risk_class"] == "read-only"
    assert parsed["reason"] == "test reason"
    assert parsed["tool_name"] == "shell"
    assert parsed["decision_id"] == "abc123"


def test_format_decision_human():
    """Human-readable output contains expected substrings."""
    from toolguard._decision import Decision
    from toolguard._models import RiskClass
    from toolguard.cli import _format_decision

    d = Decision(
        action=DecisionAction.DENY,
        risk_class=RiskClass.EXFILTRATION,
        reason="blocked: exfiltration",
        tool_name="shell",
        normalized_args={},
        decision_id="deadbeef12345678",
    )
    output = _format_decision(d, as_json=False)
    assert "DENY" in output
    assert "exfiltration" in output
    assert "deadbeef12345678" in output


# ---------------------------------------------------------------------------
# main() integration — check subcommand
# ---------------------------------------------------------------------------


def test_main_check_builtin_allow():
    """toolguard check with builtin policy on read-only call returns 0."""
    from toolguard.cli import main

    with tempfile.TemporaryDirectory() as td:
        ledger = Path(td) / "decisions.ldg"
        rc = main(
            [
                "check",
                "--policy",
                "builtin",
                "--ledger",
                str(ledger),
                "--exit-code",
                json.dumps({"tool": "shell", "arguments": {"cmd": "ls"}}),
            ]
        )
        assert rc == 0, f"Expected exit code 0 (ALLOW), got {rc}"


def test_main_check_rego_destructive_exit_code():
    """toolguard check --policy rego:... on destructive call returns 2 (DENY
    with AutoDeny default approver)."""
    from toolguard.cli import main

    with tempfile.TemporaryDirectory() as td:
        ledger = Path(td) / "decisions.ldg"
        rc = main(
            [
                "check",
                "--policy",
                "rego:policies/default.rego",
                "--ledger",
                str(ledger),
                "--exit-code",
                json.dumps({"tool": "shell", "arguments": {"cmd": "rm -rf /"}}),
            ]
        )
        # DESTRUCTIVE → REQUIRE_APPROVAL → AutoDeny → DENY → exit code 2
        assert rc == 2, f"Expected exit code 2 (DENY), got {rc}"


def test_main_check_builtin_vs_rego_same_exit_code():
    """builtin and rego policies produce same exit codes for the same input."""
    from toolguard.cli import main

    test_cases = [
        (json.dumps({"tool": "shell", "arguments": {"cmd": "ls"}}), 0),
        (json.dumps({"tool": "shell", "arguments": {"cmd": "cat .env"}}), 2),
        (json.dumps({"tool": "database", "arguments": {"query": "SELECT 1"}}), 0),
        (json.dumps({"tool": "database", "arguments": {"query": "DROP TABLE users"}}), 2),
    ]

    for tc_json, expected_rc in test_cases:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "decisions.ldg"

            rc_builtin = main(
                [
                    "check",
                    "--policy",
                    "builtin",
                    "--ledger",
                    str(ledger),
                    "--exit-code",
                    tc_json,
                ]
            )
            rc_rego = main(
                [
                    "check",
                    "--policy",
                    "rego:policies/default.rego",
                    "--ledger",
                    str(ledger),
                    "--exit-code",
                    tc_json,
                ]
            )

            assert rc_builtin == rc_rego == expected_rc, (
                f"Mismatch for {tc_json}:\n"
                f"  builtin: {rc_builtin}\n"
                f"  rego:    {rc_rego}\n"
                f"  expected: {expected_rc}"
            )


def test_main_check_invalid_json_returns_2():
    """Invalid JSON returns exit code 2."""
    from toolguard.cli import main

    rc = main(["check", "not valid json"])
    assert rc == 2, f"Expected exit code 2 for invalid JSON, got {rc}"


def test_main_check_unknown_policy_returns_2():
    """Unknown policy spec returns exit code 2."""
    from toolguard.cli import main

    rc = main(
        [
            "check",
            "--policy",
            "nonexistent",
            json.dumps({"tool": "shell", "arguments": {"cmd": "ls"}}),
        ]
    )
    assert rc == 2, f"Expected exit code 2 for unknown policy, got {rc}"


# ---------------------------------------------------------------------------
# verify-ledger
# ---------------------------------------------------------------------------


def test_verify_ledger_clean_exits_zero():
    """verify-ledger on an intact chain exits 0."""
    from toolguard.cli import main

    with tempfile.TemporaryDirectory() as td:
        ledger_path = str(Path(td) / "decisions.ldg")
        # First, create a valid chain by running check a few times
        for tc in [
            json.dumps({"tool": "shell", "arguments": {"cmd": "ls"}}),
            json.dumps({"tool": "shell", "arguments": {"cmd": "cat /etc/hosts"}}),
        ]:
            main(
                [
                    "check",
                    "--policy",
                    "builtin",
                    "--ledger",
                    ledger_path,
                    tc,
                ]
            )

        # Now verify
        rc = main(["verify-ledger", ledger_path])
        assert rc == 0, f"Expected exit 0 for clean ledger, got {rc}"


def test_verify_ledger_tampered_exits_nonzero():
    """verify-ledger on a tampered chain exits non-zero."""
    from toolguard.cli import main

    with tempfile.TemporaryDirectory() as td:
        ledger_path = str(Path(td) / "decisions.ldg")
        # Create a valid chain
        for tc in [
            json.dumps({"tool": "shell", "arguments": {"cmd": "ls"}}),
            json.dumps({"tool": "shell", "arguments": {"cmd": "whoami"}}),
        ]:
            main(
                [
                    "check",
                    "--policy",
                    "builtin",
                    "--ledger",
                    ledger_path,
                    tc,
                ]
            )

        # Tamper: corrupt a hash in the file
        with open(ledger_path) as f:
            lines = f.readlines()
        # Modify the hash of the first record
        record = json.loads(lines[0])
        record["hash"] = "00" * 32  # definitely wrong
        lines[0] = json.dumps(record, sort_keys=True) + "\n"
        with open(ledger_path, "w") as f:
            f.writelines(lines)

        # Verify should detect tampering
        rc = main(["verify-ledger", ledger_path])
        assert rc != 0, f"Expected non-zero exit for tampered ledger, got {rc}"


def test_verify_ledger_nonexistent_exits_zero():
    """verify-ledger on a non-existent file exits 0 (vacuously intact)."""
    from toolguard.cli import main

    with tempfile.TemporaryDirectory() as td:
        nonexistent = str(Path(td) / "does_not_exist.ldg")
        rc = main(["verify-ledger", nonexistent])
        assert rc == 0, f"Expected exit 0 for nonexistent ledger, got {rc}"


def test_verify_ledger_empty_file_exits_zero():
    """verify-ledger on an empty file exits 0 (vacuously intact)."""
    from toolguard.cli import main

    with tempfile.TemporaryDirectory() as td:
        empty_path = str(Path(td) / "empty.ldg")
        Path(empty_path).touch()
        rc = main(["verify-ledger", empty_path])
        assert rc == 0, f"Expected exit 0 for empty ledger, got {rc}"


# ---------------------------------------------------------------------------
# Fail-closed gate — real Rego engine must deny destructive calls
# ---------------------------------------------------------------------------


def test_rego_fail_closed_destructive_denied():
    """toolguard check --policy rego:... on destructive DROP TABLE
    returns exit code 2 (DENY) via the REAL opa/regorus engine, not
    a builtin fallback.

    This is the fail-closed acceptance test for the Rego policy engine.
    It MUST run through opa or regorus — it cannot pass via the builtin
    parser fallback.
    """
    from toolguard.cli import main

    # Verify engine is real before running the CLI test
    from toolguard.rego_policy import RegoPolicy

    rp = RegoPolicy("policies/default.rego")
    assert rp.backend in ("opa", "regorus"), (
        f"Rego backend is '{rp.backend}', not a real engine. "
        "The fail-closed Rego gate requires a real engine."
    )

    with tempfile.TemporaryDirectory() as td:
        ledger = Path(td) / "decisions.ldg"
        rc = main(
            [
                "check",
                "--policy",
                "rego:policies/default.rego",
                "--ledger",
                str(ledger),
                "--exit-code",
                json.dumps(
                    {"tool": "database", "arguments": {"query": "DROP TABLE users"}}
                ),
            ]
        )
        # DESTRUCTIVE → REQUIRE_APPROVAL → AutoDeny → DENY → exit code 2
        assert rc == 2, (
            f"Expected exit code 2 (DENY) for DROP TABLE via real Rego engine, "
            f"got {rc}.  The fail-closed gate must block destructive calls."
        )
