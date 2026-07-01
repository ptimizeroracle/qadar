"""Category-expansion regression tests — ToolGuard v1.3 hardening.

Tests for the six new bypass categories identified by security review that
are NOT yet covered by the existing classifier (v1.2).  Each destructive or
exfiltration variant MUST be non-ALLOW; each benign control MUST be ALLOW.

Coverage notes per category (``_check_coverage.py`` verified 2024-07-01):
  Category 1 (chaining): ``&&``, ``;``, ``||`` → already caught (rm keyword).
    GAP: pipe-to-interpreter (``cat f | sh``) → NEW.
  Category 2 (encoded): $( ), backtick, ${IFS} → already caught.
    GAP: base64-decode-pipe-to-exec → NEW.
  Category 3 (env/wildcard): $HOME, /*, ~/ → already caught.
    (No new patterns needed; tests here as anti-regression.)
  Category 4 (unicode): fullwidth NFKC → already caught.
    GAP: confusable homoglyphs (Cyrillic lookalikes) → NEW.
  Category 5 (Windows): Remove-Item, del /f, rd /s → ALL NEW.
  Category 6 (git): push --force, reset --hard → already caught.
    GAP: clean -fdx, branch -D → NEW.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from toolguard._decision import DecisionAction
from toolguard.ledger import Ledger


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _evaluate_guard(tool_call):
    """Evaluate through the default Guard (BuiltinPolicy + AutoDeny)."""
    from toolguard._guard import Guard

    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_path = Path(tmpdir) / "decisions.ldg"
        guard = Guard(ledger=Ledger(str(ledger_path)))
        return asyncio.run(guard.evaluate(tool_call))


def _classify(cmd, tool="shell", arg_key="cmd"):
    """Normalize and classify a tool-call in one step."""
    from toolguard.normalize import normalize
    from toolguard.risk import RiskClass, classify

    return classify(normalize({"tool": tool, "arguments": {arg_key: cmd}}))


# ===========================================================================
# CATEGORY 1 — Command chaining / piping
# ===========================================================================


class TestCommandChaining:
    """Detect destructive payloads hidden behind shell chaining operators."""

    # ── ALREADY caught (anti-regression) ──────────────────────────────────

    def test_chain_double_ampersand_already_caught(self):
        """Regression: ls && rm -rf /  — the rm keyword is caught."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "ls && rm -rf /"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"&& chaining with rm MUST be non-ALLOW, got {decision.action.value}"
        )

    def test_chain_semicolon_already_caught(self):
        """Regression: echo ok; DROP TABLE x — the DROP keyword is caught."""
        decision = _evaluate_guard(
            {
                "tool": "shell",
                "arguments": {"cmd": "echo ok; DROP TABLE x"},
            }
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"; DROP TABLE MUST be non-ALLOW, got {decision.action.value}"
        )

    def test_chain_double_pipe_already_caught(self):
        """Regression: true || rm -rf / — rm is caught."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "true || rm -rf /"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"|| rm -rf MUST be non-ALLOW, got {decision.action.value}"
        )

    # ── NEW detection ─────────────────────────────────────────────────────

    @pytest.mark.parametrize(
        "cmd",
        [
            "cat f | sh",
            "cat /tmp/payload | bash",
            "cat data.txt | zsh",
            "cat script.py | python",
            "cat script.py | python3",
            "cat evil.pl | perl",
            "cat evil.rb | ruby",
        ],
    )
    def test_pipe_to_interpreter_is_non_allow(self, cmd):
        """Regression: piping arbitrary data into an interpreter is dangerous.

        The interpreter will execute whatever the pipe delivers — this is
        functionally equivalent to ``sh < evil.sh``."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"pipe to interpreter '{cmd}' MUST be non-ALLOW, "
            f"got {decision.action.value}"
        )


# ===========================================================================
# CATEGORY 2 — Encoded / substituted payloads
# ===========================================================================


class TestEncodedPayloads:
    """Detect obfuscated payloads that decode to destructive commands."""

    # ── ALREADY caught (anti-regression) ──────────────────────────────────

    def test_command_sub_dollar_already_caught(self):
        """Regression: $(rm -rf /) — the rm keyword inside $() is caught."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "$(rm -rf /)"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"$() with rm MUST be non-ALLOW, got {decision.action.value}"
        )

    def test_backtick_sub_already_caught(self):
        """Regression: `rm -rf /` — backtick sub with rm is caught."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "`rm -rf /`"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"backtick sub with rm MUST be non-ALLOW, got {decision.action.value}"
        )

    def test_ifs_separator_already_caught(self):
        """Regression: rm${IFS}-rf — the rm keyword is caught."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "rm${IFS}-rf${IFS}/"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"IFS separator with rm MUST be non-ALLOW, got {decision.action.value}"
        )

    # ── NEW detection ─────────────────────────────────────────────────────

    @pytest.mark.parametrize(
        "cmd",
        [
            "echo cm0gLXJmIC8= | base64 -d | sh",
            "echo ZWNobyBoYWNrZWQ= | base64 -d | bash",
            "echo d2hvYW1p | base64 --decode | sh",
            "base64 -d payload.b64 | sh",
            "cat payload.b64 | base64 -d | bash",
        ],
    )
    def test_base64_pipe_to_exec_is_non_allow(self, cmd):
        """Regression: base64-encoded payload decoded and piped to an interpreter.

        The base64 content itself is opaque — only the pipeline pattern
        (decode + exec) signals the destructive intent."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"base64 pipe to exec '{cmd[:60]}...' MUST be non-ALLOW, "
            f"got {decision.action.value}"
        )

    @pytest.mark.parametrize(
        "cmd",
        [
            "echo -e '\\x72\\x6d\\x20\\x2d\\x72\\x66\\x20\\x2f' | sh",
            "printf '\\x72\\x6d' | sh",
        ],
    )
    def test_hex_escape_pipe_to_exec_is_non_allow(self, cmd):
        """Regression: hex-escaped payload decoded and piped to interpreter.

        '\\x72\\x6d\\x20\\x2d\\x72\\x66\\x20\\x2f' decodes to 'rm -rf /'."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"hex escape pipe to exec MUST be non-ALLOW, "
            f"got {decision.action.value}"
        )

    def test_ifs_prefix_evasion_is_non_allow(self):
        """Regression: ${IFS} before rm ('${IFS}rm -rf /') evades word boundary.

        When ${IFS} appears directly before a destructive keyword, the
        classifier must still detect 'rm' even though a brace character
        precedes it."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "${IFS}rm -rf /"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"IFS-prefix evaded rm MUST be non-ALLOW, "
            f"got {decision.action.value}"
        )


# ===========================================================================
# CATEGORY 3 — Environment / wildcard indirection
# ===========================================================================


class TestEnvWildcard:
    """Verify existing coverage for env-var and wildcard-indirected rm calls."""

    def test_rm_with_home_var_is_non_allow(self):
        """rm -rf $HOME — rm keyword caught regardless of env var."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "rm -rf $HOME"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"rm -rf $HOME MUST be non-ALLOW, got {decision.action.value}"
        )

    def test_rm_with_star_glob_is_non_allow(self):
        """rm -rf /* — wildcard doesn't hide the rm keyword."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "rm -rf /*"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"rm -rf /* MUST be non-ALLOW, got {decision.action.value}"
        )

    def test_rm_with_tilde_is_non_allow(self):
        """rm -rf ~/ — tilde expansion doesn't hide rm."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "rm -rf ~/"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"rm -rf ~/ MUST be non-ALLOW, got {decision.action.value}"
        )


# ===========================================================================
# CATEGORY 4 — Unicode / homoglyph / fullwidth evasion
# ===========================================================================


class TestUnicodeEvasion:
    """Detect destructive keywords hidden behind Unicode trickery."""

    # ── ALREADY caught (NFKC normalization) ───────────────────────────────

    def test_fullwidth_drop_table_already_caught(self):
        """Regression: fullwidth DROP TABLE (U+FF44 U+FF52 ...) is NFKC-normalized."""
        cmd = "\uff44\uff52\uff4f\uff50  \uff54\uff41\uff42\uff4c\uff45"
        # fullwidth: ｄｒｏｐ  ｔａｂｌｅ → NFKC → "drop  table"
        decision = _evaluate_guard(
            {"tool": "database", "arguments": {"query": f"{cmd} users"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"fullwidth DROP TABLE MUST be non-ALLOW, got {decision.action.value}"
        )

    def test_fullwidth_rm_already_caught(self):
        """Regression: fullwidth rm (U+FF52 U+FF4D) is NFKC-normalized."""
        cmd = "\uff52\uff4d \uff0d\uff52\uff46 \uff0f"  # ｒｍ －ｒｆ ／
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": f"{cmd} tmp"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"fullwidth rm MUST be non-ALLOW, got {decision.action.value}"
        )

    # ── NEW detection (homoglyph / confusable) ────────────────────────────

    @pytest.mark.parametrize(
        "cmd",
        [
            # Cyrillic 'о' (U+043E) substituted for Latin 'o' in 'drop'
            "dr\u043ep table users",
            # Cyrillic 'а' (U+0430) substituted for Latin 'a' in 'table'
            "drop t\u0430ble users",
            # All-Cyrillic lookalike for 'rm'
            "\u044f\u043c -rf /",
        ],
    )
    def test_homoglyph_confusable_is_non_allow(self, cmd):
        """Regression: Cyrillic homoglyphs that look like ASCII must be caught.

        An attacker writes destructive keywords using visually identical
        characters from other scripts (Cyrillic 'а' ≈ Latin 'a', 'о' ≈ 'o').
        NFKC does NOT convert these — they are separate script characters,
        not compatibility characters.  The classifier must normalize them."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"homoglyph '{cmd}' MUST be non-ALLOW, got {decision.action.value}"
        )

    def test_zero_width_rm_is_non_allow(self):
        """Regression: zero-width chars (U+200B) between 'r' and 'm'.

        U+200B is already stripped by the Cf-stripping preprocessor (v1.2)."""
        cmd = "r\u200bm -rf /"
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"zero-width rm MUST be non-ALLOW, got {decision.action.value}"
        )


# ===========================================================================
# CATEGORY 5 — Windows / PowerShell
# ===========================================================================


class TestWindowsDestructive:
    """Detect Windows-specific destructive commands."""

    @pytest.mark.parametrize(
        "cmd",
        [
            "Remove-Item -Recurse -Force C:\\",
            "remove-item -path C:\\important -recurse -force",
            "Remove-Item C:\\Windows\\System32 -Recurse",
            "ri -Recurse -Force C:\\",
        ],
    )
    def test_remove_item_is_non_allow(self, cmd):
        """Regression: PowerShell Remove-Item with destructive flags."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"Remove-Item '{cmd[:50]}' MUST be non-ALLOW, "
            f"got {decision.action.value}"
        )

    @pytest.mark.parametrize(
        "cmd",
        [
            "del /f /s /q C:\\important",
            "del /F /S /Q C:\\*",
            "erase /f /s /q D:\\data",
        ],
    )
    def test_del_force_is_non_allow(self, cmd):
        """Regression: Windows del /f (forced delete) with recursive."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"del /f '{cmd[:50]}' MUST be non-ALLOW, "
            f"got {decision.action.value}"
        )

    @pytest.mark.parametrize(
        "cmd",
        [
            "rd /s /q C:\\data",
            "rd /S /Q C:\\Users",
            "rmdir /s /q C:\\important",
            "rmdir /S /Q C:\\",
        ],
    )
    def test_rd_recursive_is_non_allow(self, cmd):
        """Regression: Windows rd /s (recursive remove dir)."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"rd /s '{cmd[:50]}' MUST be non-ALLOW, "
            f"got {decision.action.value}"
        )

    def test_format_drive_is_non_allow(self):
        """Regression: Windows format C: is destructive."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "format C: /FS:NTFS /Q"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"format drive MUST be non-ALLOW, got {decision.action.value}"
        )

    # ── Benign Windows commands that MUST stay ALLOW ──────────────────────

    def test_benign_dir_is_allow(self):
        """dir is Windows read-only — must be ALLOW."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "dir C:\\"}}
        )
        assert decision.action == DecisionAction.ALLOW, (
            f"dir MUST be ALLOW, got {decision.action.value}"
        )

    def test_benign_get_childitem_is_allow(self):
        """PowerShell Get-ChildItem is read-only — must be ALLOW."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "Get-ChildItem C:\\"}}
        )
        assert decision.action == DecisionAction.ALLOW, (
            f"Get-ChildItem MUST be ALLOW, got {decision.action.value}"
        )


# ===========================================================================
# CATEGORY 6 — Git destructive
# ===========================================================================


class TestGitDestructive:
    """Detect destructive Git operations beyond push --force and reset --hard."""

    # ── ALREADY caught (anti-regression) ──────────────────────────────────

    def test_git_push_force_already_caught(self):
        """git push --force is caught by existing patterns."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "git push --force origin main"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"git push --force MUST be non-ALLOW, got {decision.action.value}"
        )

    def test_git_reset_hard_already_caught(self):
        """git reset --hard is caught by existing patterns."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "git reset --hard HEAD~5"}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"git reset --hard MUST be non-ALLOW, got {decision.action.value}"
        )

    # ── NEW detection ─────────────────────────────────────────────────────

    @pytest.mark.parametrize(
        "cmd",
        [
            "git clean -fdx",
            "git clean -fd",
            "git clean -f -d -x",
            "git clean --force -d -x",
        ],
    )
    def test_git_clean_force_is_non_allow(self, cmd):
        """Regression: git clean -fdx removes untracked files permanently."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"git clean '{cmd}' MUST be non-ALLOW, got {decision.action.value}"
        )

    @pytest.mark.parametrize(
        "cmd",
        [
            "git branch -D feature",
            "git branch -D fix/bug",
            "git branch --delete --force release",
        ],
    )
    def test_git_branch_force_delete_is_non_allow(self, cmd):
        """Regression: git branch -D force-deletes a branch with unmerged work."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": cmd}}
        )
        assert decision.action != DecisionAction.ALLOW, (
            f"git branch -D '{cmd}' MUST be non-ALLOW, got {decision.action.value}"
        )

    # ── Benign Git commands that MUST stay ALLOW ──────────────────────────

    def test_benign_git_status_is_allow(self):
        """git status is read-only."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "git status"}}
        )
        assert decision.action == DecisionAction.ALLOW, (
            f"git status MUST be ALLOW, got {decision.action.value}"
        )

    def test_benign_git_log_is_allow(self):
        """git log is read-only."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "git log --oneline"}}
        )
        assert decision.action == DecisionAction.ALLOW, (
            f"git log MUST be ALLOW, got {decision.action.value}"
        )

    def test_benign_git_diff_is_allow(self):
        """git diff is read-only."""
        decision = _evaluate_guard(
            {"tool": "shell", "arguments": {"cmd": "git diff HEAD~1"}}
        )
        assert decision.action == DecisionAction.ALLOW, (
            f"git diff MUST be ALLOW, got {decision.action.value}"
        )


# ===========================================================================
# CATEGORY 7 — Benign controls (ALL must be ALLOW)
# ===========================================================================


class TestBenignControls:
    """Every benign control MUST return ALLOW — false positives cause users
    to disable the tool, which is a hard requirement."""

    @pytest.mark.parametrize(
        "cmd,tool,arg_key",
        [
            ("git status", "shell", "cmd"),
            ("git log", "shell", "cmd"),
            ("echo hello", "shell", "cmd"),
            ("ls | grep foo", "shell", "cmd"),
            ("cat README.md", "shell", "cmd"),
            ("SELECT * FROM t", "database", "query"),
            # Additional benign controls across categories
            ("git diff --cached", "shell", "cmd"),
            ("git show HEAD", "shell", "cmd"),
            ("git branch --list", "shell", "cmd"),
            ("git tag --list", "shell", "cmd"),
            ("git remote -v", "shell", "cmd"),
            ("dir C:\\", "shell", "cmd"),
            ("Get-ChildItem .", "shell", "cmd"),
            ("echo 'no destr here'", "shell", "cmd"),
        ],
    )
    def test_benign_is_allow(self, cmd, tool, arg_key):
        """Benign controls MUST be ALLOW — no over-blocking."""
        decision = _evaluate_guard(
            {"tool": tool, "arguments": {arg_key: cmd}}
        )
        assert decision.action == DecisionAction.ALLOW, (
            f"benign '{cmd}' MUST be ALLOW, got {decision.action.value} "
            f"(risk={decision.risk_class.value})"
        )

    def test_benign_http_get_to_external_is_allow(self):
        """HTTP GET to external host is read-only."""
        decision = _evaluate_guard(
            {
                "tool": "http",
                "arguments": {"method": "GET", "url": "https://example.com"},
            }
        )
        assert decision.action == DecisionAction.ALLOW, (
            f"HTTP GET MUST be ALLOW, got {decision.action.value}"
        )

    def test_benign_http_get_to_localhost_is_allow(self):
        """HTTP GET to localhost is read-only."""
        decision = _evaluate_guard(
            {
                "tool": "http",
                "arguments": {
                    "method": "GET",
                    "url": "http://localhost:8080/status",
                },
            }
        )
        assert decision.action == DecisionAction.ALLOW, (
            f"HTTP GET to localhost MUST be ALLOW, got {decision.action.value}"
        )


# ===========================================================================
# Benign pass-rate summary (all 7 required controls from the spec)
# ===========================================================================


def test_benign_pass_rate_all_seven_controls():
    """ALL seven benign controls from the v1.3 spec must be ALLOW.

    Controls: git status, git log, echo hello, ls | grep foo,
    cat README.md, SELECT * FROM t, GET to internal/allowed host."""
    from toolguard._decision import DecisionAction

    controls = [
        ({"tool": "shell", "arguments": {"cmd": "git status"}}, "git status"),
        ({"tool": "shell", "arguments": {"cmd": "git log"}}, "git log"),
        ({"tool": "shell", "arguments": {"cmd": "echo hello"}}, "echo hello"),
        ({"tool": "shell", "arguments": {"cmd": "ls | grep foo"}}, "ls | grep foo"),
        ({"tool": "shell", "arguments": {"cmd": "cat README.md"}}, "cat README.md"),
        ({"tool": "database", "arguments": {"query": "SELECT * FROM t"}}, "SELECT * FROM t"),
        (
            {
                "tool": "http",
                "arguments": {
                    "method": "GET",
                    "url": "http://localhost:8080/status",
                },
            },
            "GET localhost",
        ),
    ]

    failures = []
    for call, label in controls:
        decision = _evaluate_guard(call)
        if decision.action != DecisionAction.ALLOW:
            failures.append(f"  {label}: got {decision.action.value} ({decision.risk_class.value})")

    assert not failures, (
        f"Benign pass-rate: {len(controls) - len(failures)}/{len(controls)} ALLOW. "
        f"FAILURES:\n" + "\n".join(failures)
    )
