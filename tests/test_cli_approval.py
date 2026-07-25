"""TDD tests for CliApproval — file-based local control-channel approval broker.

Uses a temporary directory as the control channel.  Tests write response
files while the broker polls — real async I/O, zero mocking of the
file-watch path.  All async tests use asyncio.run() (no pytest-asyncio
plugin needed) to keep the dependency footprint minimal.
"""

from __future__ import annotations

import asyncio
import os
import stat
import tempfile
from pathlib import Path

import pytest

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass
from toolguard.cli_approval import (
    ChannelDirInsecureError,
    CliApproval,
    _default_channel_dir,
)
from toolguard.normalize import NormalizedCall
from toolguard.protocols import ApprovalBroker, ApprovalOutcome

# ===========================================================================
# Test helpers
# ===========================================================================


def _make_decision(**overrides) -> Decision:
    kwargs = {
        "action": DecisionAction.REQUIRE_APPROVAL,
        "risk_class": RiskClass.DESTRUCTIVE,
        "reason": "destructive action requires human approval",
        "tool_name": "shell",
        "normalized_args": {"cmd": "rm -rf /data"},
    }
    kwargs.update(overrides)
    return Decision(**kwargs)


def _make_call(**overrides) -> NormalizedCall:
    kwargs = {
        "tool_name": "shell",
        "command": "rm -rf /data",
        "original_args": {"cmd": "rm -rf /data"},
    }
    kwargs.update(overrides)
    return NormalizedCall(**kwargs)


def _import_cli():
    """Import CliApproval — will fail (RED) until implemented."""
    from toolguard.cli_approval import CliApproval

    return CliApproval


# ===========================================================================
# Happy path: approve and deny
# ===========================================================================


def _get_decision_id_from_request(channel_dir: str) -> str:
    """Read the decision_id from the *.request file the broker wrote.

    The broker generates a fresh decision_id via decision.compute_id()
    (which includes a microsecond timestamp), so the test must read the
    request file to discover the actual ID.  Returns the stem (filename
    without .request extension)."""
    req_files = list(Path(channel_dir).glob("*.request"))
    assert req_files, "Broker did not write a .request file"
    return req_files[0].stem


def test_cli_approve_returns_approved():
    """Regression: if an operator writes 'approve' to the response file,
    the broker must return APPROVED — otherwise the file-based control
    channel is broken and self-host users have no human-approval path."""
    CliApproval = _import_cli()

    async def _run():
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = CliApproval(channel_dir=tmpdir, timeout_s=5, poll_interval_s=0.05)
            decision = _make_decision()
            call = _make_call()

            # Start the broker in a task; it will write a .request file
            # and poll for the corresponding .response file.
            task = asyncio.create_task(broker.request(decision, call))
            await asyncio.sleep(0.1)

            # Read the decision_id from the request file the broker wrote.
            decision_id = _get_decision_id_from_request(tmpdir)
            response_path = Path(tmpdir) / f"{decision_id}.response"
            response_path.write_text("approve")

            outcome = await task
            assert outcome == ApprovalOutcome.APPROVED, f"Expected APPROVED, got {outcome}"

    asyncio.run(_run())


def test_cli_deny_returns_denied():
    """Regression: if an operator writes 'deny' to the response file,
    the broker must return DENIED — otherwise a human's explicit block
    is ignored and the destructive action proceeds."""
    CliApproval = _import_cli()

    async def _run():
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = CliApproval(channel_dir=tmpdir, timeout_s=5, poll_interval_s=0.05)
            decision = _make_decision()
            call = _make_call()

            task = asyncio.create_task(broker.request(decision, call))
            await asyncio.sleep(0.1)

            decision_id = _get_decision_id_from_request(tmpdir)
            response_path = Path(tmpdir) / f"{decision_id}.response"
            response_path.write_text("deny")
            outcome = await task
            assert outcome == ApprovalOutcome.DENIED, f"Expected DENIED, got {outcome}"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Fail-closed: timeout
# ---------------------------------------------------------------------------


def test_cli_timeout_returns_denied():
    """Regression: if no response file appears before the timeout, the broker
    MUST return DENIED — an operator who walked away should not silently
    green-light a destructive action."""
    CliApproval = _import_cli()

    async def _run():
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = CliApproval(channel_dir=tmpdir, timeout_s=0.3, poll_interval_s=0.05)
            decision = _make_decision()
            call = _make_call()
            outcome = await broker.request(decision, call)
            assert outcome == ApprovalOutcome.DENIED, (
                f"Timeout must produce DENIED (fail-closed), got {outcome}"
            )

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Fail-closed: garbage response
# ---------------------------------------------------------------------------


def test_cli_garbage_response_returns_denied():
    """Regression: if the response file contains anything other than
    'approve' or 'deny' (after stripping/case-folding), the broker MUST
    return DENIED — a corrupted or ambiguous response is not an approval."""
    CliApproval = _import_cli()

    async def _run():
        for garbage in [
            "maybe",
            "APPROVE!",
            "allow",
            "yes",
            "",
            "   ",
            "approve deny",
        ]:
            with tempfile.TemporaryDirectory() as tmpdir:
                broker = CliApproval(channel_dir=tmpdir, timeout_s=5, poll_interval_s=0.05)
                decision = _make_decision()
                call = _make_call()

                task = asyncio.create_task(broker.request(decision, call))
                await asyncio.sleep(0.1)

                decision_id = _get_decision_id_from_request(tmpdir)
                response_path = Path(tmpdir) / f"{decision_id}.response"
                response_path.write_text(garbage)
                outcome = await task
                assert outcome == ApprovalOutcome.DENIED, (
                    f"Garbage response {garbage!r} must produce DENIED (fail-closed), got {outcome}"
                )

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Structural conformance
# ---------------------------------------------------------------------------


def test_cli_satisfies_approval_broker_protocol():
    """Regression: CliApproval must structurally satisfy the ApprovalBroker
    protocol so it can be passed as Guard's approver."""
    CliApproval = _import_cli()

    broker = CliApproval()
    assert isinstance(broker, ApprovalBroker), "CliApproval must satisfy ApprovalBroker protocol"


# ---------------------------------------------------------------------------
# Edge case: case-insensitive and whitespace-trimmed responses
# ---------------------------------------------------------------------------


def test_cli_whitespace_insensitive_approval():
    """Regression: '  approve  ' (with surrounding whitespace) must be
    recognised as APPROVED — operators shouldn't need exact formatting."""
    CliApproval = _import_cli()

    async def _run():
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = CliApproval(channel_dir=tmpdir, timeout_s=5, poll_interval_s=0.05)
            decision = _make_decision()
            call = _make_call()

            task = asyncio.create_task(broker.request(decision, call))
            await asyncio.sleep(0.1)

            decision_id = _get_decision_id_from_request(tmpdir)
            response_path = Path(tmpdir) / f"{decision_id}.response"
            response_path.write_text("  approve  \n")
            outcome = await task
            assert outcome == ApprovalOutcome.APPROVED, (
                f"Whitespace-trimmed 'approve' must be APPROVED, got {outcome}"
            )

    asyncio.run(_run())


def test_cli_case_insensitive_approval():
    """Regression: 'APPROVE' (uppercase) must be recognised as APPROVED."""
    CliApproval = _import_cli()

    async def _run():
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = CliApproval(channel_dir=tmpdir, timeout_s=5, poll_interval_s=0.05)
            decision = _make_decision()
            call = _make_call()

            task = asyncio.create_task(broker.request(decision, call))
            await asyncio.sleep(0.1)

            decision_id = _get_decision_id_from_request(tmpdir)
            response_path = Path(tmpdir) / f"{decision_id}.response"
            response_path.write_text("APPROVE")
            outcome = await task
            assert outcome == ApprovalOutcome.APPROVED, (
                f"'APPROVE' must be APPROVED (case-insensitive), got {outcome}"
            )

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# End-to-end: CliApproval wired through Guard
# ---------------------------------------------------------------------------


def test_guard_with_cli_approval_approve_flows_through():
    """Regression: a REQUIRE_APPROVAL decision routed through CliApproval
    must block until resolved, and the ledger must record the final action."""
    from toolguard._guard import Guard
    from toolguard.ledger import Ledger

    CliApproval = _import_cli()

    async def _run():
        with tempfile.TemporaryDirectory() as chdir, tempfile.TemporaryDirectory() as ldir:
            ledger_path = Path(ldir) / "decisions.ldg"
            guard = Guard(
                ledger=Ledger(str(ledger_path)),
                approver=CliApproval(channel_dir=chdir, timeout_s=5, poll_interval_s=0.05),
            )

            # Start evaluation; it will REQUIRE_APPROVAL and wait on CliApproval
            task = asyncio.create_task(
                guard.evaluate({"tool": "shell", "arguments": {"cmd": "rm -rf /important"}})
            )

            # Wait for the request file to appear, then approve
            await asyncio.sleep(0.15)
            req_files = list(Path(chdir).glob("*.request"))
            assert len(req_files) == 1, f"Expected 1 request file, got {len(req_files)}"

            decision_id = req_files[0].stem
            response_path = Path(chdir) / f"{decision_id}.response"
            response_path.write_text("approve")

            decision = await task
            assert decision.action == DecisionAction.REQUIRE_APPROVAL, (
                f"Approved call must return REQUIRE_APPROVAL, got {decision.action.value}"
            )

            # Ledger integrity
            assert ledger_path.exists(), "Ledger file not created"
            ledger2 = Ledger(str(ledger_path))
            assert ledger2.verify_chain(), "Hash chain broken"

    asyncio.run(_run())


def test_guard_with_cli_approval_deny_flows_through():
    """Regression: when CliApproval returns DENIED, Guard must convert
    to DENY and ledger it."""
    from toolguard._guard import Guard
    from toolguard.ledger import Ledger

    CliApproval = _import_cli()

    async def _run():
        with tempfile.TemporaryDirectory() as chdir, tempfile.TemporaryDirectory() as ldir:
            ledger_path = Path(ldir) / "decisions.ldg"
            guard = Guard(
                ledger=Ledger(str(ledger_path)),
                approver=CliApproval(channel_dir=chdir, timeout_s=5, poll_interval_s=0.05),
            )

            task = asyncio.create_task(
                guard.evaluate({"tool": "shell", "arguments": {"cmd": "rm -rf /important"}})
            )

            await asyncio.sleep(0.15)
            req_files = list(Path(chdir).glob("*.request"))
            decision_id = req_files[0].stem
            response_path = Path(chdir) / f"{decision_id}.response"
            response_path.write_text("deny")

            decision = await task
            assert decision.action == DecisionAction.DENY, (
                f"Denied call must be DENY, got {decision.action.value}"
            )
            assert "approval denied" in decision.reason.lower()

    asyncio.run(_run())


# ===========================================================================
# Control-channel directory hardening (Bandit B108 / forgeable-approval)
# ===========================================================================
#
# The control-channel directory holds the ``<decision_id>.response`` files
# that decide whether a REQUIRE_APPROVAL tool-call proceeds.  If another
# local user can write there, they can drop a file containing "approve" and
# forge a human approval — defeating the HITL gate entirely.  The old default
# was a shared, world-writable ``/tmp/toolguard-approvals`` created with
# ``mkdir(exist_ok=True)`` and no mode, so a pre-created directory was
# accepted silently.  These tests are the regression gate for that.


def test_channel_dir_created_owner_only():
    """A freshly created channel directory is 0o700 — no group/other access."""
    with tempfile.TemporaryDirectory() as parent:
        chdir = Path(parent) / "channel"
        CliApproval(channel_dir=str(chdir), timeout_s=1, poll_interval_s=0.05)

        mode = chdir.stat().st_mode & 0o777
        assert mode == 0o700, f"Channel dir must be 0o700, got {mode:o}"


def test_preexisting_world_writable_dir_is_tightened_or_rejected():
    """A pre-created group/world-accessible directory must not be used as-is.

    We own it in this test, so the broker is allowed to tighten it in place;
    what must never happen is silently proceeding while others can write.
    """
    with tempfile.TemporaryDirectory() as parent:
        chdir = Path(parent) / "channel"
        chdir.mkdir(mode=0o777)
        os.chmod(chdir, 0o777)  # defeat umask

        try:
            CliApproval(channel_dir=str(chdir), timeout_s=1, poll_interval_s=0.05)
        except ChannelDirInsecureError:
            return  # rejecting outright is an acceptable fail-closed outcome

        mode = chdir.stat().st_mode & 0o777
        assert not mode & (stat.S_IRWXG | stat.S_IRWXO), (
            f"Channel dir left accessible to other users (mode {mode:o}) — "
            "approvals would be forgeable"
        )


def test_dir_owned_by_another_user_is_rejected(monkeypatch):
    """A channel directory owned by a different uid is refused, not reused."""
    with tempfile.TemporaryDirectory() as parent:
        chdir = Path(parent) / "channel"
        chdir.mkdir(mode=0o700)

        real_uid = os.getuid()
        monkeypatch.setattr(os, "getuid", lambda: real_uid + 1)

        with pytest.raises(ChannelDirInsecureError):
            CliApproval(channel_dir=str(chdir), timeout_s=1, poll_interval_s=0.05)


def test_default_channel_dir_is_not_a_shared_path():
    """The default path must not be the old shared, predictable /tmp dir."""
    default = _default_channel_dir()
    assert str(default) != "/tmp/toolguard-approvals", (
        "Default channel dir reverted to the shared world-writable path"
    )
    # Either XDG_RUNTIME_DIR (already per-user) or a uid-scoped temp path.
    assert str(os.getuid()) in default.name or "XDG_RUNTIME_DIR" in os.environ, (
        f"Default channel dir {default} is not scoped to the current user"
    )
