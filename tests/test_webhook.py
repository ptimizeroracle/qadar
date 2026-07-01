"""TDD tests for WebhookApproval — fail-closed human-in-the-loop approval broker.

Every test below states the specific regression it catches.  The stub HTTP
server runs in a thread (no aiohttp.web needed) so tests are fast and
deterministic — zero network flakiness.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import tempfile

import pytest

from toolguard._decision import Decision, DecisionAction
from toolguard._models import RiskClass
from toolguard.normalize import NormalizedCall
from toolguard.protocols import ApprovalBroker, ApprovalOutcome


# ===========================================================================
# Stub HTTP server — runs in a background thread, configurable per test
# ===========================================================================


class StubHandler(BaseHTTPRequestHandler):
    """Handler whose behaviour is set via class-level variables before each test."""

    # Set by the fixture before each test:
    respond_json: dict | None = None       # JSON body to return
    respond_status: int = 200              # HTTP status code
    respond_delay: float = 0.0             # seconds to sleep before responding
    respond_headers: dict = {"Content-Type": "application/json"}

    def do_POST(self):
        if self.respond_delay:
            time.sleep(self.respond_delay)
        self.send_response(self.respond_status)
        for key, val in self.respond_headers.items():
            self.send_header(key, val)
        self.end_headers()
        if self.respond_json is not None:
            self.wfile.write(json.dumps(self.respond_json).encode())
        else:
            self.wfile.write(b"not json <html>garbage</html>")

    def log_message(self, format, *args):
        """Suppress stderr log noise during tests."""
        pass


class StubServer:
    """Context manager that starts a stub HTTP server on a random port."""

    def __init__(self):
        self._server: HTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def _run(self):
        assert self._server is not None
        self._server.serve_forever()

    def start(self):
        self._server = HTTPServer(("127.0.0.1", 0), StubHandler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        if self._server:
            self._server.shutdown()
        if self._thread:
            self._thread.join(timeout=2)

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.stop()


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


# ===========================================================================
# WebhookApproval tests — fail-closed contract
# ===========================================================================
# The module under test does not exist yet (RED phase).  Import it inside
# each test with a try/except so the test suite fails with ImportError
# rather than a cryptic syntax error at the top of the file.


def _import_webhook():
    """Import WebhookApproval — will fail (RED) until implemented."""
    from toolguard.webhook import WebhookApproval
    return WebhookApproval


# ---------------------------------------------------------------------------
# Happy path: approve and deny
# ---------------------------------------------------------------------------


def test_webhook_approve_returns_approved():
    """Regression: if the webhook returns {"decision":"approve"}, the broker
    must return APPROVED — otherwise the human-in-the-loop path is dead and
    all REQUIRE_APPROVAL decisions become permanent DENY.

    Uses a real stub HTTP server running on localhost to verify the full
    HTTP round-trip, not a mocked session."""
    WebhookApproval = _import_webhook()

    with StubServer() as server:
        StubHandler.respond_json = {"decision": "approve"}
        StubHandler.respond_status = 200

        broker = WebhookApproval(server.url, timeout_s=5)
        decision = _make_decision()
        call = _make_call()

        async def _run():
            return await broker.request(decision, call)

        outcome = asyncio.run(_run())
        assert outcome == ApprovalOutcome.APPROVED, (
            f"Expected APPROVED, got {outcome}"
        )


def test_webhook_deny_returns_denied():
    """Regression: if the webhook returns {"decision":"deny"}, the broker
    must return DENIED — otherwise a human's explicit denial is ignored
    and the dangerous action proceeds."""
    WebhookApproval = _import_webhook()

    with StubServer() as server:
        StubHandler.respond_json = {"decision": "deny"}
        StubHandler.respond_status = 200

        broker = WebhookApproval(server.url, timeout_s=5)
        decision = _make_decision()
        call = _make_call()

        async def _run():
            return await broker.request(decision, call)

        outcome = asyncio.run(_run())
        assert outcome == ApprovalOutcome.DENIED, (
            f"Expected DENIED, got {outcome}"
        )


# ---------------------------------------------------------------------------
# Fail-closed: timeout
# ---------------------------------------------------------------------------


def test_webhook_timeout_returns_denied():
    """Regression: if the webhook server does not respond within the timeout,
    the broker MUST return DENIED — waiting forever or defaulting to ALLOW
    would let a hung approver silently greenlight destructive actions."""
    WebhookApproval = _import_webhook()

    with StubServer() as server:
        # Server sleeps 5 seconds, but broker timeout is 0.5s
        StubHandler.respond_json = {"decision": "approve"}
        StubHandler.respond_status = 200
        StubHandler.respond_delay = 5.0

        broker = WebhookApproval(server.url, timeout_s=0.5)
        decision = _make_decision()
        call = _make_call()

        async def _run():
            return await broker.request(decision, call)

        outcome = asyncio.run(_run())
        assert outcome == ApprovalOutcome.DENIED, (
            f"Timeout must produce DENIED (fail-closed), got {outcome}"
        )


# ---------------------------------------------------------------------------
# Fail-closed: transport / connection error
# ---------------------------------------------------------------------------


def test_webhook_connection_error_returns_denied():
    """Regression: if the webhook server is unreachable (connection refused),
    the broker MUST return DENIED — a network partition should never
    silently default to ALLOW."""
    WebhookApproval = _import_webhook()

    # Find a port that's not listening
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]
    # Socket is closed now so port is free and nothing is listening

    broker = WebhookApproval(
        f"http://127.0.0.1:{dead_port}", timeout_s=2
    )
    decision = _make_decision()
    call = _make_call()

    async def _run():
        return await broker.request(decision, call)

    outcome = asyncio.run(_run())
    assert outcome == ApprovalOutcome.DENIED, (
        f"Connection error must produce DENIED (fail-closed), got {outcome}"
    )


# ---------------------------------------------------------------------------
# Fail-closed: garbage / non-JSON response
# ---------------------------------------------------------------------------


def test_webhook_garbage_response_returns_denied():
    """Regression: if the webhook returns non-JSON content (e.g. an HTML
    error page, a reverse-proxy timeout page, or plain text), the broker
    MUST return DENIED — parsing garbage as 'approve' would be disastrous."""
    WebhookApproval = _import_webhook()

    with StubServer() as server:
        StubHandler.respond_json = None  # triggers raw text, not JSON
        StubHandler.respond_status = 200

        broker = WebhookApproval(server.url, timeout_s=5)
        decision = _make_decision()
        call = _make_call()

        async def _run():
            return await broker.request(decision, call)

        outcome = asyncio.run(_run())
        assert outcome == ApprovalOutcome.DENIED, (
            f"Garbage response must produce DENIED (fail-closed), got {outcome}"
        )


# ---------------------------------------------------------------------------
# Fail-closed: non-200 HTTP status
# ---------------------------------------------------------------------------


def test_webhook_non_200_status_returns_denied():
    """Regression: if the webhook returns a 500 or other error status,
    the broker MUST return DENIED — server errors are not approvals."""
    WebhookApproval = _import_webhook()

    with StubServer() as server:
        StubHandler.respond_json = {"decision": "approve"}
        StubHandler.respond_status = 500

        broker = WebhookApproval(server.url, timeout_s=5)
        decision = _make_decision()
        call = _make_call()

        async def _run():
            return await broker.request(decision, call)

        outcome = asyncio.run(_run())
        assert outcome == ApprovalOutcome.DENIED, (
            f"HTTP 500 must produce DENIED (fail-closed), got {outcome}"
        )


# ---------------------------------------------------------------------------
# Fail-closed: missing / ambiguous decision field
# ---------------------------------------------------------------------------


def test_webhook_missing_decision_field_returns_denied():
    """Regression: if the webhook returns valid JSON but no "decision" key,
    the broker MUST return DENIED — ambiguous responses are not approvals."""
    WebhookApproval = _import_webhook()

    with StubServer() as server:
        StubHandler.respond_json = {"status": "ok", "message": "processed"}
        StubHandler.respond_status = 200

        broker = WebhookApproval(server.url, timeout_s=5)
        decision = _make_decision()
        call = _make_call()

        async def _run():
            return await broker.request(decision, call)

        outcome = asyncio.run(_run())
        assert outcome == ApprovalOutcome.DENIED, (
            f"Missing decision field must produce DENIED (fail-closed), got {outcome}"
        )


def test_webhook_ambiguous_decision_field_returns_denied():
    """Regression: if the webhook returns {"decision":"maybe"} or any
    unrecognised value, the broker MUST return DENIED — only the exact
    strings 'approve' and 'deny' are valid."""
    WebhookApproval = _import_webhook()

    with StubServer() as server:
        StubHandler.respond_json = {"decision": "maybe_later"}
        StubHandler.respond_status = 200

        broker = WebhookApproval(server.url, timeout_s=5)
        decision = _make_decision()
        call = _make_call()

        async def _run():
            return await broker.request(decision, call)

        outcome = asyncio.run(_run())
        assert outcome == ApprovalOutcome.DENIED, (
            f"Ambiguous decision value must produce DENIED (fail-closed), got {outcome}"
        )


# ---------------------------------------------------------------------------
# Structural conformance
# ---------------------------------------------------------------------------


def test_webhook_satisfies_approval_broker_protocol():
    """Regression: WebhookApproval must structurally satisfy the ApprovalBroker
    protocol so it can be passed as Guard's approver without isinstance errors."""
    WebhookApproval = _import_webhook()

    broker = WebhookApproval("http://localhost:1", timeout_s=1)
    assert isinstance(broker, ApprovalBroker), (
        "WebhookApproval must satisfy ApprovalBroker protocol"
    )


# ---------------------------------------------------------------------------
# End-to-end: WebhookApproval wired through Guard
# ---------------------------------------------------------------------------


def test_guard_with_webhook_approval_approve_flows_through():
    """Regression: a REQUIRE_APPROVAL decision routed through WebhookApproval
    must block until resolved, and the ledger must record the final resolved
    action.  This is the full end-to-end human-in-the-loop path."""
    from toolguard._guard import Guard
    from toolguard.ledger import Ledger
    WebhookApproval = _import_webhook()

    with StubServer() as server:
        StubHandler.respond_json = {"decision": "approve"}
        StubHandler.respond_status = 200

        with tempfile.TemporaryDirectory() as tmpdir:
            ledger_path = Path(tmpdir) / "decisions.ldg"
            guard = Guard(
                ledger=Ledger(str(ledger_path)),
                approver=WebhookApproval(server.url, timeout_s=5),
            )

            decision = asyncio.run(
                guard.evaluate(
                    {"tool": "shell", "arguments": {"cmd": "rm -rf /important"}}
                )
            )

            # With approval granted, the decision stays REQUIRE_APPROVAL
            # (the human approved it, so the caller sees it was an
            # approved-required call that passed)
            assert decision.action == DecisionAction.REQUIRE_APPROVAL, (
                f"Approved destructive call must return REQUIRE_APPROVAL, "
                f"got {decision.action.value}"
            )

            # Ledger must exist with exactly one record
            assert ledger_path.exists(), "Ledger file not created after webhook approval"
            lines = ledger_path.read_text().strip().split("\n")
            assert len(lines) == 1, f"Expected 1 ledger record, got {len(lines)}"

            # Chain must verify
            ledger2 = Ledger(str(ledger_path))
            assert ledger2.verify_chain(), "Hash chain broken after webhook approval"


def test_guard_with_webhook_approval_deny_flows_through():
    """Regression: when WebhookApproval returns DENIED, the Guard must convert
    the REQUIRE_APPROVAL to DENY and record it in the ledger."""
    from toolguard._guard import Guard
    from toolguard.ledger import Ledger
    WebhookApproval = _import_webhook()

    with StubServer() as server:
        StubHandler.respond_json = {"decision": "deny"}
        StubHandler.respond_status = 200

        with tempfile.TemporaryDirectory() as tmpdir:
            ledger_path = Path(tmpdir) / "decisions.ldg"
            guard = Guard(
                ledger=Ledger(str(ledger_path)),
                approver=WebhookApproval(server.url, timeout_s=5),
            )

            decision = asyncio.run(
                guard.evaluate(
                    {"tool": "shell", "arguments": {"cmd": "rm -rf /important"}}
                )
            )

            assert decision.action == DecisionAction.DENY, (
                f"Denied destructive call must be DENY, got {decision.action.value}"
            )
            assert "approval denied" in decision.reason.lower(), (
                f"Reason must mention approval denial, got: {decision.reason}"
            )

            # Ledger must exist
            assert ledger_path.exists()
            ledger2 = Ledger(str(ledger_path))
            assert ledger2.verify_chain()
